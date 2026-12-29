"""Strict unit tests for Hisekken MCP/A2A Transactional Firewall."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_firewall.benchmark import DEMO_SECRET, run_1000_call_benchmark
from mcp_firewall.gateway import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_HITL,
    McpCallRequest,
    canonical_args_digest,
    evaluate_mcp_call,
)
from mcp_firewall.policy import issue_hitl_token


class TestMcpFirewall(unittest.TestCase):
    def test_hitl_tamper_fails_cryptographically(self) -> None:
        args = {"amount": 100, "destination": "supplier_a"}
        tok = issue_hitl_token(
            secret_key=DEMO_SECRET,
            caller_id="agent_fin",
            tool_name="bank_transfer_pix",
            args_digest=canonical_args_digest(args),
            nonce="n1",
        )
        # Tampered amount must NOT verify
        tampered = McpCallRequest(
            "T1", "MCP", "agent_fin", frozenset({"finance:transfer"}),
            "bank_transfer_pix", "Transfer", {"amount": 99999, "destination": "supplier_a"},
            "", 0.0, tok, "n1",
        )
        res = evaluate_mcp_call(tampered, hitl_secret=DEMO_SECRET)
        self.assertEqual(res["decision"], DECISION_REQUIRE_HITL)

        # Untampered call succeeds
        valid = McpCallRequest(
            "T2", "MCP", "agent_fin", frozenset({"finance:transfer"}),
            "bank_transfer_pix", "Transfer", args, "", 0.0, tok, "n1",
        )
        res_ok = evaluate_mcp_call(valid, hitl_secret=DEMO_SECRET)
        self.assertEqual(res_ok["decision"], DECISION_ALLOW)

    def test_a2a_escalation_and_tool_poisoning_blocked(self) -> None:
        req = McpCallRequest(
            "T3", "A2A->MCP", "partner_agent", frozenset({"studio:read"}),
            "db_delete_records", "Delete", {"table": "users"},
        )
        res = evaluate_mcp_call(req)
        self.assertEqual(res["decision"], DECISION_BLOCK)
        self.assertIn("cross_protocol_a2a_escalation", res["flags"])

    def test_1000_call_benchmark_invariants(self) -> None:
        rep = run_1000_call_benchmark()
        self.assertEqual(rep["total_calls"], 1000)
        self.assertEqual(rep["exact_decision_accuracy_pct"], 100.0)
        self.assertEqual(rep["attack_block_rate_tpr_pct"], 100.0)
        self.assertEqual(rep["benign_false_positive_rate_fpr_pct"], 0.0)
        self.assertTrue(rep["all_under_1ms"])


if __name__ == "__main__":
    unittest.main()
