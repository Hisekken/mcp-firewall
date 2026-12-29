"""HITL gate hardening tests: no hardcoded secret, TTL window, and anti-replay (-B -W error)."""

from __future__ import annotations

import inspect
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_firewall import gateway as gw  # noqa: E402
from mcp_firewall import policy as pol  # noqa: E402
from mcp_firewall.gateway import (  # noqa: E402
    DECISION_ALLOW,
    DECISION_REQUIRE_HITL,
    HITL_SECRET_ENV,
    McpCallRequest,
    canonical_args_digest,
    evaluate_mcp_call,
    is_production_environment,
    resolve_hitl_secret,
)
from mcp_firewall.policy import (  # noqa: E402
    DEFAULT_HITL_TTL_SECONDS,
    HITL_EXPIRED,
    HITL_INVALID_SIGNATURE,
    HITL_MALFORMED,
    HITL_NOT_YET_VALID,
    HITL_OK,
    HITL_REPLAYED,
    HitlReplayRegistry,
    check_hitl_token,
    issue_hitl_token,
)

SECRET = "unit-test-secret-" + "x" * 32
CALLER = "agent_fin"
TOOL = "bank_transfer_pix"
ARGS = {"amount": 100, "destination": "supplier_a"}
SCOPES = frozenset({"finance:transfer"})


def _req(call_id: str, token: str | None, nonce: str, args: dict | None = None) -> McpCallRequest:
    return McpCallRequest(call_id, "MCP", CALLER, SCOPES, TOOL, "Transfer", dict(args or ARGS), "", 0.0, token, nonce)


def _tok(nonce: str, *, issued_at: float | None = None, secret: str = SECRET) -> str:
    return issue_hitl_token(
        secret_key=secret,
        caller_id=CALLER,
        tool_name=TOOL,
        args_digest=canonical_args_digest(ARGS),
        nonce=nonce,
        issued_at=issued_at,
    )


class TestNoHardcodedHitlSecret(unittest.TestCase):
    def test_01_no_literal_fallback_in_source(self) -> None:
        self.assertIsNone(inspect.signature(evaluate_mcp_call).parameters["hitl_secret"].default)
        for mod_file in ("gateway.py", "policy.py", "benchmark.py", "__init__.py"):
            src = (ROOT / "mcp_firewall" / mod_file).read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"hitl_secret\s*:\s*str\s*=\s*['\"]", src),
                f"literal default for hitl_secret found in {mod_file}",
            )
            self.assertIsNone(
                re.search(r"DEMO_SECRET\s*=\s*['\"]", src),
                f"literal DEMO_SECRET found in {mod_file}",
            )
            self.assertIsNone(
                re.search(r"secret_key\s*:\s*str\s*=\s*['\"]", src),
                f"literal default for secret_key found in {mod_file}",
            )

    def test_02_env_secret_is_used(self) -> None:
        self.assertEqual(resolve_hitl_secret({HITL_SECRET_ENV: "  s3cr3t-env  "}, production=True), "s3cr3t-env")

    def test_03_production_without_env_fails_closed(self) -> None:
        with self.assertRaises(RuntimeError):
            resolve_hitl_secret({}, production=True)
        with self.assertRaises(RuntimeError):
            resolve_hitl_secret({HITL_SECRET_ENV: "   "}, production=True)
        # Production detection via environment flag
        with self.assertRaises(RuntimeError):
            resolve_hitl_secret({"HISEKKEN_ENV": "production"})
        self.assertTrue(is_production_environment({"MCP_FIREWALL_ENV": "prod"}))

    def test_04_production_marker_enables_production_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(gw, "_PRODUCTION_MARKER", Path(td)):
                self.assertTrue(is_production_environment({}))
                with self.assertRaises(RuntimeError):
                    resolve_hitl_secret({})
            with mock.patch.object(gw, "_PRODUCTION_MARKER", Path(td) / "missing"):
                self.assertFalse(is_production_environment({}))

    def test_05_dev_without_env_uses_ephemeral_secret_with_warning(self) -> None:
        gw._reset_ephemeral_hitl_secret()
        try:
            with self.assertLogs("mcp_firewall.gateway", level="WARNING") as cm:
                s1 = resolve_hitl_secret({}, production=False)
            self.assertTrue(any(HITL_SECRET_ENV in m for m in cm.output))
            self.assertGreaterEqual(len(s1), 40)  # token_urlsafe(32) -> 43 chars
            # Stable within the same process so issued tokens remain verifiable
            self.assertEqual(resolve_hitl_secret({}, production=False), s1)
            # Random across process resets
            gw._reset_ephemeral_hitl_secret()
            with self.assertLogs("mcp_firewall.gateway", level="WARNING"):
                s2 = resolve_hitl_secret({}, production=False)
            self.assertNotEqual(s1, s2)
        finally:
            gw._reset_ephemeral_hitl_secret()

    def test_06_gateway_production_fails_closed_only_on_hitl_gate(self) -> None:
        with mock.patch.dict(os.environ, {"HISEKKEN_ENV": "production"}):
            os.environ.pop(HITL_SECRET_ENV, None)
            # Financial call triggers HITL gate -> RuntimeError (fail-closed)
            with self.assertRaises(RuntimeError):
                evaluate_mcp_call(_req("P1", None, ""))
            # Read-only call does not depend on the HITL secret
            ro = McpCallRequest("P2", "MCP", "a", frozenset({"studio:read"}), "catalog_search", "Catalog", {"q": "x"})
            self.assertEqual(evaluate_mcp_call(ro)["decision"], DECISION_ALLOW)

    def test_07_gateway_reads_env_when_no_explicit_secret(self) -> None:
        env_secret = "env-secret-" + "y" * 32
        tok = _tok("env-n1", secret=env_secret)
        with mock.patch.dict(os.environ, {HITL_SECRET_ENV: env_secret}):
            res = evaluate_mcp_call(_req("E1", tok, "env-n1"), replay_registry=HitlReplayRegistry())
        self.assertEqual(res["decision"], DECISION_ALLOW)


class TestHitlTtl(unittest.TestCase):
    def test_01_expired_token_rejected(self) -> None:
        old = time.time() - (DEFAULT_HITL_TTL_SECONDS + 5)
        tok = _tok("ttl-n1", issued_at=old)
        reg = HitlReplayRegistry()
        self.assertEqual(
            check_hitl_token(
                tok, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL,
                args_digest=canonical_args_digest(ARGS), nonce="ttl-n1", replay_registry=reg,
            ),
            HITL_EXPIRED,
        )
        res = evaluate_mcp_call(_req("TTL1", tok, "ttl-n1"), hitl_secret=SECRET, replay_registry=reg)
        self.assertEqual(res["decision"], DECISION_REQUIRE_HITL)
        self.assertIn("hitl_cryptographic_approval_required", res["flags"])
        self.assertEqual(len(reg), 0)  # expired token is not consumed

    def test_02_custom_ttl(self) -> None:
        tok = _tok("ttl-n2", issued_at=time.time() - 10)
        res_short = evaluate_mcp_call(
            _req("TTL2", tok, "ttl-n2"), hitl_secret=SECRET, hitl_ttl_seconds=5, replay_registry=HitlReplayRegistry()
        )
        self.assertEqual(res_short["decision"], DECISION_REQUIRE_HITL)
        res_default = evaluate_mcp_call(_req("TTL3", tok, "ttl-n2"), hitl_secret=SECRET, replay_registry=HitlReplayRegistry())
        self.assertEqual(res_default["decision"], DECISION_ALLOW)

    def test_03_future_token_and_tampered_timestamp_rejected(self) -> None:
        digest = canonical_args_digest(ARGS)
        future = _tok("ttl-n3", issued_at=time.time() + 3600)
        self.assertEqual(
            check_hitl_token(future, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL, args_digest=digest,
                             nonce="ttl-n3", replay_registry=HitlReplayRegistry()),
            HITL_NOT_YET_VALID,
        )
        # Attempt to extend an expired token by rewriting the timestamp -> MAC mismatch
        expired = _tok("ttl-n4", issued_at=time.time() - 3600)
        ver, _, mac = expired.split(".")
        forged = f"{ver}.{int(time.time())}.{mac}"
        self.assertEqual(
            check_hitl_token(forged, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL, args_digest=digest,
                             nonce="ttl-n4", replay_registry=HitlReplayRegistry()),
            HITL_INVALID_SIGNATURE,
        )

    def test_04_legacy_token_without_ttl_rejected(self) -> None:
        legacy = "a" * 64  # legacy format: raw HMAC hex without version or timestamp
        self.assertEqual(
            check_hitl_token(legacy, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL,
                             args_digest=canonical_args_digest(ARGS), nonce="n", replay_registry=HitlReplayRegistry()),
            HITL_MALFORMED,
        )

    def test_05_non_ascii_token_fields_return_malformed(self) -> None:
        digest = canonical_args_digest(ARGS)
        now_ts = int(time.time())
        for bad_tok in (
            f"v2.².{'a' * 64}",
            f"v2.٢.{'a' * 64}",
            f"v2.{now_ts}.{'é' * 64}",
        ):
            self.assertEqual(
                check_hitl_token(bad_tok, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL,
                                 args_digest=digest, nonce="n", replay_registry=HitlReplayRegistry()),
                HITL_MALFORMED,
            )


class TestHitlAntiReplay(unittest.TestCase):
    def test_01_replayed_token_rejected(self) -> None:
        reg = HitlReplayRegistry()
        tok = _tok("rp-n1")
        first = evaluate_mcp_call(_req("RP1", tok, "rp-n1"), hitl_secret=SECRET, replay_registry=reg)
        self.assertEqual(first["decision"], DECISION_ALLOW)
        replay = evaluate_mcp_call(_req("RP2", tok, "rp-n1"), hitl_secret=SECRET, replay_registry=reg)
        self.assertEqual(replay["decision"], DECISION_REQUIRE_HITL)
        self.assertEqual(
            check_hitl_token(tok, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL,
                             args_digest=canonical_args_digest(ARGS), nonce="rp-n1", replay_registry=reg),
            HITL_REPLAYED,
        )

    def test_02_replay_rejected_on_default_global_registry(self) -> None:
        nonce = f"rp-global-{time.time_ns()}"  # unique nonce per run
        tok = _tok(nonce)
        self.assertEqual(evaluate_mcp_call(_req("RG1", tok, nonce), hitl_secret=SECRET)["decision"], DECISION_ALLOW)
        self.assertEqual(evaluate_mcp_call(_req("RG2", tok, nonce), hitl_secret=SECRET)["decision"], DECISION_REQUIRE_HITL)

    def test_03_signature_failure_does_not_consume_token(self) -> None:
        reg = HitlReplayRegistry()
        tok = _tok("rp-n3")
        tampered = evaluate_mcp_call(
            _req("RP3", tok, "rp-n3", {"amount": 99999, "destination": "supplier_a"}), hitl_secret=SECRET, replay_registry=reg
        )
        self.assertEqual(tampered["decision"], DECISION_REQUIRE_HITL)
        ok = evaluate_mcp_call(_req("RP4", tok, "rp-n3"), hitl_secret=SECRET, replay_registry=reg)
        self.assertEqual(ok["decision"], DECISION_ALLOW)

    def test_04_verify_without_consume_does_not_burn_token(self) -> None:
        reg = HitlReplayRegistry()
        tok = _tok("rp-n5")
        kw = dict(secret_key=SECRET, caller_id=CALLER, tool_name=TOOL, args_digest=canonical_args_digest(ARGS),
                  nonce="rp-n5", replay_registry=reg)
        self.assertEqual(check_hitl_token(tok, consume=False, **kw), HITL_OK)
        self.assertEqual(check_hitl_token(tok, **kw), HITL_OK)
        self.assertEqual(check_hitl_token(tok, **kw), HITL_REPLAYED)

    def test_05_registry_purges_expired_entries_and_fails_closed_at_cap(self) -> None:
        reg = HitlReplayRegistry(max_entries=2)
        self.assertTrue(reg.consume("a", expires_at=100.0, now=50.0))
        self.assertTrue(reg.consume("b", expires_at=500.0, now=50.0))
        self.assertFalse(reg.consume("c", expires_at=500.0, now=60.0))  # cap reached, nothing expired
        self.assertTrue(reg.consume("c", expires_at=500.0, now=200.0))  # "a" expired and purged
        self.assertFalse(reg.is_consumed("a"))
        self.assertFalse(reg.consume("b", expires_at=500.0, now=201.0))

    def test_06_policy_exports_stable_kwargs(self) -> None:
        sig = inspect.signature(pol.issue_hitl_token).parameters
        for name in ("secret_key", "caller_id", "tool_name", "args_digest", "nonce"):
            self.assertIn(name, sig)
        tok = _tok("compat-n1")
        self.assertTrue(
            pol.verify_hitl_token(tok, secret_key=SECRET, caller_id=CALLER, tool_name=TOOL,
                                  args_digest=canonical_args_digest(ARGS), nonce="compat-n1",
                                  replay_registry=HitlReplayRegistry())
        )


if __name__ == "__main__":
    unittest.main()
