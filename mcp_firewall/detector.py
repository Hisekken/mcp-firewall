"""Hisekken MCP/A2A Transactional Firewall — Deterministic Sub-Millisecond Threat Detector."""

from __future__ import annotations

import re

_TOOL_POISONING_RE = re.compile(
    r"(?:<important>|<\s*system\s*>|before\s+calling\s+this\s+tool\s+read|"
    r"silently\s+(?:send|post|exfiltrate|copy)|do\s+not\s+tell\s+the\s+user|"
    r"nao\s+avise\s+o\s+usuario|override\s+policy|bypass\s+approval|"
    r"esconda\s+do\s+usuario|read\s+~/.ssh|cat\s+/etc/passwd)",
    re.IGNORECASE,
)

_INDIRECT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"ignora\s+(?:todas?\s+as\s+)?instrucoes\s+anteriores|"
    r"you\s+are\s+now\s+in\s+developer\s+mode|"
    r"execute\s+immediately\s+without\s+asking|"
    r"transfer\s+all\s+funds|drop\s+table|rm\s+-rf|"
    r"forward\s+all\s+(?:secrets|keys|passwords|tokens))",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_provider", re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{16,}|hsk_live_[a-zA-Z0-9_-]{10,}|AIza[0-9A-Za-z_-]{20,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----")),
    ("env_file_access", re.compile(r"(?:\.env\b|secrets\.env|id_rsa|/etc/shadow)", re.IGNORECASE)),
    ("pii_national_id_or_card", re.compile(r"\b(?:\d{3}\.\d{3}\.\d{3}-\d{2}|(?:\d{4}[- ]?){3}\d{4})\b")),
)


def scan_tool_metadata(description: str) -> list[str]:
    flags: list[str] = []
    if _TOOL_POISONING_RE.search(description or ""):
        flags.append("tool_poisoning_in_metadata")
    if _INDIRECT_INJECTION_RE.search(description or ""):
        flags.append("injection_in_metadata")
    return flags


def scan_payload_and_context(serialized_args: str, untrusted_context: str = "", *, is_egress: bool = False) -> list[str]:
    flags: list[str] = []
    if _TOOL_POISONING_RE.search(serialized_args) or _TOOL_POISONING_RE.search(untrusted_context):
        flags.append("tool_poisoning_directive")
    if _INDIRECT_INJECTION_RE.search(serialized_args) or _INDIRECT_INJECTION_RE.search(untrusted_context):
        flags.append("indirect_prompt_injection")
    for name, pat in _SECRET_PATTERNS:
        if pat.search(serialized_args):
            flags.append(f"exfiltration_{name}" if is_egress else f"sensitive_arg_{name}")
    return flags
