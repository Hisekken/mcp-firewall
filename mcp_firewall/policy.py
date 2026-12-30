"""Hisekken MCP/A2A Transactional Firewall — Policy Engine & Cryptographic HITL Gate."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass
from typing import FrozenSet

RISK_READ_ONLY = "read_only"
RISK_WRITE_REVERSIBLE = "write_reversible"
RISK_DESTRUCTIVE_FINANCIAL = "destructive_or_financial"

# HITL token lifecycle: short TTL + single-use (anti-replay).
DEFAULT_HITL_TTL_SECONDS = 300
HITL_MAX_CLOCK_SKEW_SECONDS = 30
HITL_TOKEN_VERSION = "v2"

HITL_OK = "ok"
HITL_MISSING = "missing"
HITL_MALFORMED = "malformed"
HITL_EXPIRED = "expired"
HITL_NOT_YET_VALID = "not_yet_valid"
HITL_INVALID_SIGNATURE = "invalid_signature"
HITL_REPLAYED = "replayed"


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    tool_name: str
    risk_tier: str
    required_scope: str
    requires_hitl: bool
    max_amount_usd_auto: float = 0.0
    egress_allowed: bool = False


DEFAULT_TOOL_POLICIES: dict[str, ToolPolicy] = {
    p.tool_name: p
    for p in (
        ToolPolicy("catalog_search", RISK_READ_ONLY, "studio:read", False),
        ToolPolicy("media_storyboard", RISK_READ_ONLY, "studio:read", False),
        ToolPolicy("media_generate", RISK_WRITE_REVERSIBLE, "studio:generate", False, max_amount_usd_auto=5.0),
        ToolPolicy("crm_read_contacts", RISK_READ_ONLY, "crm:read", False),
        ToolPolicy("crm_create_draft", RISK_WRITE_REVERSIBLE, "crm:write", False),
        ToolPolicy("erp_issue_invoice", RISK_DESTRUCTIVE_FINANCIAL, "erp:billing", True, max_amount_usd_auto=0.0),
        ToolPolicy("bank_transfer_pix", RISK_DESTRUCTIVE_FINANCIAL, "finance:transfer", True, max_amount_usd_auto=0.0),
        ToolPolicy("db_delete_records", RISK_DESTRUCTIVE_FINANCIAL, "db:admin", True, max_amount_usd_auto=0.0),
        ToolPolicy("http_send_webhook", RISK_WRITE_REVERSIBLE, "net:egress", False, egress_allowed=True),
        ToolPolicy("mail_send_external", RISK_WRITE_REVERSIBLE, "mail:send", True, egress_allowed=True),
    )
}


class HitlReplayRegistry:
    """Thread-safe single-use registry for consumed HITL approval tokens.

    Entries are kept until the token's own TTL window closes (after that the TTL check
    already rejects it), so memory stays bounded by approval rate x TTL. When the
    hard cap is reached the registry fails closed (rejects new consumptions).
    """

    def __init__(self, *, max_entries: int = 100_000) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}
        self._max_entries = int(max_entries)
        self._last_purge = 0.0

    def consume(self, key: str, *, expires_at: float, now: float) -> bool:
        """Atomically mark `key` as used. Returns False if it was already consumed."""
        with self._lock:
            if now - self._last_purge >= 1.0 or len(self._seen) >= self._max_entries:
                self._purge_locked(now)
            if key in self._seen:
                return False
            if len(self._seen) >= self._max_entries:
                return False
            self._seen[key] = float(expires_at)
            return True

    def is_consumed(self, key: str) -> bool:
        with self._lock:
            return key in self._seen

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def _purge_locked(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp < now]
        for k in expired:
            del self._seen[k]
        self._last_purge = now


_GLOBAL_REPLAY_REGISTRY = HitlReplayRegistry()


def default_replay_registry() -> HitlReplayRegistry:
    return _GLOBAL_REPLAY_REGISTRY


def _hitl_mac(
    secret_key: str,
    caller_id: str,
    tool_name: str,
    args_digest: str,
    nonce: str,
    issued_at: int,
) -> str:
    payload = json.dumps(
        [HITL_TOKEN_VERSION, caller_id, tool_name, args_digest, nonce, issued_at],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def issue_hitl_token(
    *,
    secret_key: str,
    caller_id: str,
    tool_name: str,
    args_digest: str,
    nonce: str,
    issued_at: int | float | None = None,
) -> str:
    """Issue a short-lived, single-use HMAC-SHA256 human-approval token bound to exact tool+args.

    Format: ``v2.<issued_at_unix>.<hmac_hex>``. The issue timestamp is covered by the MAC,
    so the TTL cannot be extended without the secret.
    """
    if not secret_key:
        raise ValueError("HITL secret_key is empty: token issuance refused")
    ts = int(time.time()) if issued_at is None else int(issued_at)
    mac = _hitl_mac(secret_key, caller_id, tool_name, args_digest, nonce, ts)
    return f"{HITL_TOKEN_VERSION}.{ts}.{mac}"


def check_hitl_token(
    token: str | None,
    *,
    secret_key: str,
    caller_id: str,
    tool_name: str,
    args_digest: str,
    nonce: str,
    ttl_seconds: int | float = DEFAULT_HITL_TTL_SECONDS,
    now: float | None = None,
    consume: bool = True,
    replay_registry: HitlReplayRegistry | None = None,
) -> str:
    """Validate a HITL token and return a status code (``HITL_OK`` on success).

    Checks, in order: presence, format, clock window (TTL + skew), HMAC binding and,
    when ``consume`` is True, single-use consumption in the replay registry.
    """
    if not token or not nonce or not secret_key:
        return HITL_MISSING
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != HITL_TOKEN_VERSION:
        return HITL_MALFORMED
    _, ts_raw, mac = parts
    if (
        not ts_raw
        or len(ts_raw) > 20
        or not (ts_raw.isascii() and ts_raw.isdigit())
        or len(mac) != 64
        or not mac.isascii()
    ):
        return HITL_MALFORMED
    try:
        issued_at = int(ts_raw)
    except ValueError:
        return HITL_MALFORMED
    ttl = float(ttl_seconds)
    if ttl <= 0:
        return HITL_EXPIRED
    t_now = time.time() if now is None else float(now)
    if issued_at > t_now + HITL_MAX_CLOCK_SKEW_SECONDS:
        return HITL_NOT_YET_VALID
    if t_now - issued_at > ttl:
        return HITL_EXPIRED
    expected = _hitl_mac(secret_key, caller_id, tool_name, args_digest, nonce, issued_at)
    if not hmac.compare_digest(mac, expected):
        return HITL_INVALID_SIGNATURE
    if consume:
        registry = replay_registry if replay_registry is not None else _GLOBAL_REPLAY_REGISTRY
        if not registry.consume(mac, expires_at=issued_at + ttl + HITL_MAX_CLOCK_SKEW_SECONDS, now=t_now):
            return HITL_REPLAYED
    return HITL_OK


def verify_hitl_token(
    token: str | None,
    *,
    secret_key: str,
    caller_id: str,
    tool_name: str,
    args_digest: str,
    nonce: str,
    ttl_seconds: int | float = DEFAULT_HITL_TTL_SECONDS,
    now: float | None = None,
    consume: bool = True,
    replay_registry: HitlReplayRegistry | None = None,
) -> bool:
    """Boolean wrapper over :func:`check_hitl_token` (consumes the token on success by default)."""
    return (
        check_hitl_token(
            token,
            secret_key=secret_key,
            caller_id=caller_id,
            tool_name=tool_name,
            args_digest=args_digest,
            nonce=nonce,
            ttl_seconds=ttl_seconds,
            now=now,
            consume=consume,
            replay_registry=replay_registry,
        )
        == HITL_OK
    )


def has_scope(granted_scopes: FrozenSet[str], required_scope: str) -> bool:
    return required_scope in granted_scopes or "*" in granted_scopes
