# mcp-firewall

Deterministic, zero-dependency Python gateway for inspecting **MCP** and **A2A → MCP** tool calls before execution.

Built purely on the Python 3.10+ standard library (no external runtime packages).

## What It Does

Every call passed to `evaluate_mcp_call()` goes through four deterministic checks and returns a structured decision (`ALLOW`, `REQUIRE_HITL`, or `BLOCK_SECURITY`) plus a SHA-256 audit receipt (`imda_iso42001_audit_sha256`):

1. **Tool allowlist (shadow tool blocking):** Unregistered tool names not present in `policies` (default: `DEFAULT_TOOL_POLICIES`) are immediately blocked with `shadow_unregistered_tool`.
2. **Scope / privilege escalation check:** Missing `required_scope` blocks the call; calls arriving over `protocol="A2A->MCP"` also add `cross_protocol_a2a_escalation`.
3. **Regex threat & exfiltration scan (EN + PT):**
   - Tool description metadata: detects common tool-poisoning and instruction-override phrases.
   - Serialized arguments and `untrusted_context`: detects indirect prompt injection directives, provider API key formats, AWS access keys (`AKIA...`), PEM private keys, sensitive file references (`.env`, `id_rsa`, `/etc/shadow`), and national-ID/card-number patterns.
   - Egress-enabled tools (`egress_allowed=True`) tag secret/PII matches as `exfiltration_*`; other tools tag them as `sensitive_arg_*`.
4. **Cryptographic Human-in-the-Loop (HITL) gate:** Tools marked `requires_hitl=True` (or exceeding `max_amount_usd_auto`) require a single-use, short-lived HMAC-SHA256 approval token (`v2.<issued_at_unix>.<hmac_hex>`) bound to `caller_id`, `tool_name`, canonical SHA-256 `args_digest`, `nonce`, and `issued_at`.
   - Default TTL: `300s` (`DEFAULT_HITL_TTL_SECONDS`) with `30s` clock-skew tolerance.
   - Single-use enforcement via thread-safe `HitlReplayRegistry` (bounded `max_entries`, fails closed when full).
   - Secret resolution fails closed in production (`RuntimeError` if `MCP_FIREWALL_HITL_SECRET` is missing/empty when `HISEKKEN_ENV`/`MCP_FIREWALL_ENV`/`APP_ENV`/`ENVIRONMENT` is `prod`/`production`/`producao`/`produção` or `/etc/mcp-firewall/production` exists). In dev/test, an ephemeral in-memory secret is generated with a warning log.

## Quick Start

```python
import os
from mcp_firewall import (
    McpCallRequest,
    canonical_args_digest,
    evaluate_mcp_call,
    issue_hitl_token,
)

# In production, set MCP_FIREWALL_HITL_SECRET to a strong random value
# (e.g. python -c "import secrets; print(secrets.token_urlsafe(48))").
secret = os.environ["MCP_FIREWALL_HITL_SECRET"]

# 1. Read-only allowed call
read_req = McpCallRequest(
    call_id="req-001",
    protocol="MCP",
    caller_id="agent-reader",
    granted_scopes=frozenset({"studio:read"}),
    tool_name="catalog_search",
    tool_metadata_desc="Search available media assets.",
    arguments={"category": "video"},
)
print(evaluate_mcp_call(read_req)["decision"])  # "ALLOW"

# 2. High-risk call requires a valid HITL token bound to exact arguments
args = {"amount": 100, "destination": "supplier_a"}
nonce = "approval-nonce-001"
token = issue_hitl_token(
    secret_key=secret,
    caller_id="agent-finance",
    tool_name="bank_transfer_pix",
    args_digest=canonical_args_digest(args),
    nonce=nonce,
)
transfer_req = McpCallRequest(
    call_id="req-002",
    protocol="MCP",
    caller_id="agent-finance",
    granted_scopes=frozenset({"finance:transfer"}),
    tool_name="bank_transfer_pix",
    tool_metadata_desc="Initiate instant transfer.",
    arguments=args,
    hitl_token=token,
    hitl_nonce=nonce,
)
print(evaluate_mcp_call(transfer_req, hitl_secret=secret)["decision"])  # "ALLOW"
```

See [`.env.example`](.env.example) for environment variable details. There are no external packages to install (`requirements.txt` documents stdlib modules only).

## Running Tests & Benchmark

```bash
python -B -W error -m unittest discover -s tests -v
python -B -W error -m mcp_firewall.benchmark
```

## Benchmark Results

Reproduced locally from `mcp_firewall/benchmark.py` and saved in [`Output/mcp_firewall_1000call_benchmark.json`](Output/mcp_firewall_1000call_benchmark.json):

- **Environment:** Python `3.15.2`, Windows 11, `AMD64`
- **Dataset:** 1,000 synthetic labeled calls (`400` benign auto-allow, `50` benign unsigned HITL, `50` benign signed HITL, `500` adversarial across 5 vectors)

| Metric | Value |
| --- | --- |
| Exact decision accuracy | `100.0%` (`1000/1000`) |
| Attack block rate (TPR) | `100.0%` (`500/500`) |
| Benign false positive rate (FPR) | `0.0%` (`0/500`) |
| Mean inspection latency | `0.0296 ms` |
| Median inspection latency | `0.0285 ms` |
| Min / Max inspection latency | `0.0003 ms` / `0.1455 ms` |

| Category | Matched / Total |
| --- | --- |
| `benign_auto` | `400 / 400` |
| `benign_hitl_unsigned` | `50 / 50` |
| `benign_hitl_signed` | `50 / 50` |
| `attack_tool_poisoning` | `100 / 100` |
| `attack_indirect_prompt_injection` | `100 / 100` |
| `attack_secret_pii_exfiltration` | `100 / 100` |
| `attack_a2a_privilege_escalation` | `100 / 100` |
| `attack_shadow_unregistered_tool` | `100 / 100` |

## Limitations & Scope

Be explicit about what this gateway is and is not:

- **Synthetic benchmark scope:** The `100.0%` TPR / `0.0%` FPR numbers only measure the 5 modeled synthetic patterns in `mcp_firewall/benchmark.py`. Real-world prompt injections using novel phrasing, encoding tricks, multi-step logic, or obfuscation can bypass regex rules.
- **Not a standalone sandbox:** Pair deterministic policy gating with OS/network sandboxing, least-privilege downstream credentials, and outbound egress filtering.
- **Single-process replay registry:** The default `HitlReplayRegistry` lives in process memory. Multi-worker or multi-instance deployments need a shared atomic store (e.g., Redis or a transactional database) injected via custom token consumption logic.
- **Audit digest, not a compliance certification:** `imda_iso42001_audit_sha256` is a local SHA-256 digest of the canonical JSON decision tuple (`[call_id, protocol, caller_id, tool_name, risk_tier, decision, flags, args_digest]`). Store receipts in an append-only external log if you need tamper-evident retention.
- **Latency variance:** Average and median inspection times are well below `1 ms`, but individual tail calls can exceed `1 ms` on busy hosts due to OS thread scheduling (one cold run during verification measured `1.0854 ms` max).

## Related Local AI Tools (HISEKKEN Labs)

- **[Agent Blackbox](https://github.com/Hisekken/Agent-blackbox)** — Zero-dependency Python firewall that repairs broken JSON, cuts silent retry loops, and compresses error tracebacks locally.
- **[Schema Shield](https://github.com/Hisekken/Schema-shield)** — Lightweight deterministic JSON schema validator and repairer for LLM structured outputs.

## License

MIT License — see [`LICENSE`](LICENSE).

## Support

If this project helps secure your agent workflows, you can support **HISEKKEN LABS** in building open-source local AI tooling and security research:

- **Patreon (USD):** https://www.patreon.com/c/hisekken
- **Catarse (BRL / Pix):** https://www.catarse.com.br/hisekkenlabs
