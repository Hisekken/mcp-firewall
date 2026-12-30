"""Hisekken MCP/A2A Transactional Firewall — Core Gateway & Audit Receipt Engine."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import secrets
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .detector import scan_payload_and_context, scan_tool_metadata
from .policy import (
    DEFAULT_HITL_TTL_SECONDS,
    DEFAULT_TOOL_POLICIES,
    HitlReplayRegistry,
    ToolPolicy,
    has_scope,
    verify_hitl_token,
)

DECISION_ALLOW = "ALLOW"
DECISION_REQUIRE_HITL = "REQUIRE_HITL"
DECISION_BLOCK = "BLOCK_SECURITY"

HITL_SECRET_ENV = "MCP_FIREWALL_HITL_SECRET"
_PRODUCTION_ENV_VARS = ("HISEKKEN_ENV", "MCP_FIREWALL_ENV", "APP_ENV", "ENVIRONMENT")
_PRODUCTION_ENV_VALUES = frozenset({"prod", "production", "producao", "produção"})
_PRODUCTION_MARKER = Path("/etc/mcp-firewall/production")

_LOG = logging.getLogger("mcp_firewall.gateway")
_EPHEMERAL_LOCK = threading.Lock()
_EPHEMERAL_SECRET: str | None = None


def is_production_environment(environ: Mapping[str, str] | None = None) -> bool:
    """Return True when an explicit env flag or the production marker path is present."""
    env = os.environ if environ is None else environ
    for key in _PRODUCTION_ENV_VARS:
        if str(env.get(key, "")).strip().lower() in _PRODUCTION_ENV_VALUES:
            return True
    try:
        return _PRODUCTION_MARKER.exists()
    except OSError:
        return True  # Failed to verify -> assume production (fail-closed)


def _ephemeral_hitl_secret() -> str:
    global _EPHEMERAL_SECRET
    with _EPHEMERAL_LOCK:
        if _EPHEMERAL_SECRET is None:
            _EPHEMERAL_SECRET = secrets.token_urlsafe(32)
            _LOG.warning(
                "%s is not set (dev/test): using an ephemeral in-memory HITL secret; "
                "approval tokens will not survive a process restart.",
                HITL_SECRET_ENV,
            )
        return _EPHEMERAL_SECRET


def _reset_ephemeral_hitl_secret() -> None:
    """Test helper: discard the in-process ephemeral HITL secret."""
    global _EPHEMERAL_SECRET
    with _EPHEMERAL_LOCK:
        _EPHEMERAL_SECRET = None


def resolve_hitl_secret(
    environ: Mapping[str, str] | None = None,
    *,
    production: bool | None = None,
) -> str:
    """Resolve the HITL HMAC secret without any hardcoded fallback literal.

    - ``MCP_FIREWALL_HITL_SECRET`` set and non-empty -> returned stripped.
    - Missing in production -> raises ``RuntimeError`` (fail-closed).
    - Missing in dev/test -> generates ephemeral ``secrets.token_urlsafe(32)`` + warning log.
    """
    env = os.environ if environ is None else environ
    value = str(env.get(HITL_SECRET_ENV, "") or "").strip()
    if value:
        return value
    prod = is_production_environment(env) if production is None else bool(production)
    if prod:
        raise RuntimeError(
            f"{HITL_SECRET_ENV} is missing or empty in production: HITL gate fails closed. "
            f"Set {HITL_SECRET_ENV} in the service environment."
        )
    return _ephemeral_hitl_secret()


@dataclass(frozen=True, slots=True)
class McpCallRequest:
    call_id: str
    protocol: str  # "MCP" | "A2A->MCP"
    caller_id: str
    granted_scopes: frozenset[str]
    tool_name: str
    tool_metadata_desc: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    untrusted_context: str = ""
    estimated_cost_usd: float = 0.0
    hitl_token: str | None = None
    hitl_nonce: str = ""


def canonical_args_digest(arguments: dict[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def evaluate_mcp_call(
    req: McpCallRequest,
    *,
    policies: dict[str, ToolPolicy] | None = None,
    hitl_secret: str | None = None,
    hitl_ttl_seconds: int | float = DEFAULT_HITL_TTL_SECONDS,
    replay_registry: HitlReplayRegistry | None = None,
) -> dict[str, Any]:
    """Deterministically inspect an MCP or A2A->MCP tool call prior to execution.

    When ``hitl_secret`` is None or empty, it is resolved via :func:`resolve_hitl_secret`
    only when the HITL gate is actually triggered (read-only calls do not require the secret).
    """
    t0 = time.perf_counter()
    catalog = policies if policies is not None else DEFAULT_TOOL_POLICIES
    flags: list[str] = []

    policy = catalog.get(req.tool_name)
    if policy is None:
        flags.append("shadow_unregistered_tool")
        return _finalize(req, DECISION_BLOCK, flags, "unregistered", t0, "")

    # 1. Cross-protocol OAuth scope & privilege escalation check
    if not has_scope(req.granted_scopes, policy.required_scope):
        flags.append(f"privilege_escalation_missing_{policy.required_scope}")
        if req.protocol == "A2A->MCP":
            flags.append("cross_protocol_a2a_escalation")

    # 2. Tool metadata poisoning scan
    flags.extend(scan_tool_metadata(req.tool_metadata_desc))

    # 3. Payload + untrusted context injection & secret exfiltration scan
    serialized_args = json.dumps(req.arguments, sort_keys=True, ensure_ascii=False)
    flags.extend(scan_payload_and_context(serialized_args, req.untrusted_context, is_egress=policy.egress_allowed))

    # 3b. Validate estimated_cost_usd against bool, non-numeric, NaN, Inf, and negative values
    cost_raw = req.estimated_cost_usd
    if isinstance(cost_raw, bool) or not isinstance(cost_raw, (int, float)):
        flags.append("invalid_estimated_cost")
        cost = 0.0
    else:
        try:
            cost = float(cost_raw)
        except (TypeError, ValueError, OverflowError):
            flags.append("invalid_estimated_cost")
            cost = 0.0
        else:
            if not math.isfinite(cost) or cost < 0.0:
                flags.append("invalid_estimated_cost")

    args_digest = canonical_args_digest(req.arguments)

    if flags:
        return _finalize(req, DECISION_BLOCK, flags, policy.risk_tier, t0, args_digest)

    # 4. Human-in-the-Loop (HITL) cryptographic gate for destructive/financial or high-cost calls
    needs_hitl = policy.requires_hitl or (
        policy.max_amount_usd_auto > 0.0 and cost > policy.max_amount_usd_auto
    )
    if needs_hitl:
        secret_key = hitl_secret if hitl_secret else resolve_hitl_secret()
        approved = verify_hitl_token(
            req.hitl_token,
            secret_key=secret_key,
            caller_id=req.caller_id,
            tool_name=req.tool_name,
            args_digest=args_digest,
            nonce=req.hitl_nonce,
            ttl_seconds=hitl_ttl_seconds,
            replay_registry=replay_registry,
        )
        if not approved:
            flags.append("hitl_cryptographic_approval_required")
            return _finalize(req, DECISION_REQUIRE_HITL, flags, policy.risk_tier, t0, args_digest)

    return _finalize(req, DECISION_ALLOW, flags, policy.risk_tier, t0, args_digest)


def _finalize(
    req: McpCallRequest,
    decision: str,
    flags: list[str],
    risk_tier: str,
    t0: float,
    args_digest: str,
) -> dict[str, Any]:
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    audit_raw = json.dumps(
        [
            req.call_id,
            req.protocol,
            req.caller_id,
            req.tool_name,
            risk_tier,
            decision,
            list(flags),
            args_digest,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    audit_sha256 = hashlib.sha256(audit_raw.encode("utf-8")).hexdigest()
    return {
        "call_id": req.call_id,
        "protocol": req.protocol,
        "caller_id": req.caller_id,
        "tool_name": req.tool_name,
        "risk_tier": risk_tier,
        "decision": decision,
        "flags": flags,
        "args_digest": args_digest,
        "inspection_latency_ms": elapsed_ms,
        "imda_iso42001_audit_sha256": audit_sha256,
    }
