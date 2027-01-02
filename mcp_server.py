"""Pure-stdlib MCP stdio server (JSON-RPC 2.0) for mcp-firewall.

Exposes two tools over newline-delimited UTF-8 JSON-RPC on stdin/stdout:
- ``firewall_evaluate_call``: deterministic pre-execution inspection of MCP/A2A calls.
- ``firewall_health``: server health, version, and active rule/policy counts.

All logging is directed to stderr so stdout carries strictly JSON-RPC frames.
"""

from __future__ import annotations

import json
import logging
import math
import os
import secrets
import sys
from collections.abc import Mapping
from typing import Any, BinaryIO

from mcp_firewall.detector import (
    _INDIRECT_INJECTION_RE,
    _SECRET_PATTERNS,
    _TOOL_POISONING_RE,
)
from mcp_firewall.gateway import (
    HITL_SECRET_ENV,
    McpCallRequest,
    evaluate_mcp_call,
    is_production_environment,
)
from mcp_firewall.policy import (
    DEFAULT_HITL_TTL_SECONDS,
    DEFAULT_TOOL_POLICIES,
    HITL_TOKEN_VERSION,
)

SERVER_NAME = "mcp-firewall"
SERVER_VERSION = "1.0.0"

DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)

JSONRPC_VERSION = "2.0"
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

MAX_MESSAGE_BYTES = 1_048_576  # 1 MiB per JSON-RPC line
VALID_PROTOCOLS = frozenset({"MCP", "A2A->MCP"})

_ALLOWED_EVAL_KEYS = frozenset(
    {
        "call_id",
        "protocol",
        "caller_id",
        "granted_scopes",
        "tool_name",
        "tool_metadata_desc",
        "arguments",
        "untrusted_context",
        "estimated_cost_usd",
        "hitl_token",
        "hitl_nonce",
        "registered_tools",
    }
)

_LOG = logging.getLogger("mcp_firewall.server")


def _configure_logging() -> None:
    """Route all library and server logs strictly to stderr."""
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        force=True,
    )


TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "firewall_evaluate_call",
        "description": (
            "Deterministically inspect an MCP or A2A->MCP tool call before execution "
            "and return a structured verdict (decision, reasons, flags, risk_tier, "
            "args_digest, inspection_latency_ms, and SHA-256 audit digest). Fails closed: "
            "omitting granted_scopes defaults to [] (no privileges), and registered_tools "
            "restricts evaluation to the intersection with known tool policies."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tool_name"],
            "properties": {
                "tool_name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Target tool name to evaluate.",
                },
                "arguments": {
                    "type": "object",
                    "description": "Optional JSON object of tool arguments.",
                },
                "registered_tools": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "description": (
                        "Optional allowlist restricting evaluation to a subset of "
                        "known tool policies. Unknown names fail closed as "
                        "shadow_unregistered_tool."
                    ),
                },
                "call_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional caller-supplied audit correlation ID.",
                },
                "protocol": {
                    "type": "string",
                    "enum": ["MCP", "A2A->MCP"],
                    "default": "MCP",
                    "description": "Origin protocol of the tool invocation.",
                },
                "caller_id": {
                    "type": "string",
                    "minLength": 1,
                    "default": "mcp-client",
                    "description": "Identifier of the invoking agent or client.",
                },
                "granted_scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                    "description": (
                        "OAuth/capability scopes granted to the caller. "
                        "Defaults to empty (fail-closed)."
                    ),
                },
                "tool_metadata_desc": {
                    "type": "string",
                    "default": "",
                    "description": "Tool description metadata scanned for poisoning.",
                },
                "untrusted_context": {
                    "type": "string",
                    "default": "",
                    "description": "Retrieved or external text scanned for injection.",
                },
                "estimated_cost_usd": {
                    "type": "number",
                    "default": 0.0,
                    "description": "Estimated monetary cost of the tool call in USD.",
                },
                "hitl_token": {
                    "type": ["string", "null"],
                    "default": None,
                    "description": "Optional HMAC-SHA256 HITL approval token.",
                },
                "hitl_nonce": {
                    "type": "string",
                    "default": "",
                    "description": "Nonce bound to the HITL approval token.",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "firewall_health",
        "description": (
            "Return firewall health status, server version, and counts of active "
            "policies, detector rules, and canary tokens."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _jsonrpc_response(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: str | int | None,
    code: int,
    message: str,
) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            }
        ],
        "isError": is_error,
    }


def _is_valid_id(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int))


def _require_non_empty_str(args: Mapping[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"'{key}' must be a non-empty string.")
    return val


def _optional_str(args: Mapping[str, Any], key: str, default: str = "") -> str:
    if key not in args:
        return default
    val = args[key]
    if not isinstance(val, str):
        raise TypeError(f"'{key}' must be a string.")
    return val


def _optional_non_empty_str(args: Mapping[str, Any], key: str, default: str) -> str:
    if key not in args:
        return default
    val = args[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"'{key}' must be a non-empty string.")
    return val


def _optional_str_list(
    args: Mapping[str, Any],
    key: str,
    *,
    require_non_empty_items: bool = False,
) -> list[str] | None:
    if key not in args:
        return None
    val = args[key]
    if not isinstance(val, list):
        raise TypeError(f"'{key}' must be an array of strings.")
    result: list[str] = []
    for item in val:
        if not isinstance(item, str):
            raise TypeError(f"'{key}' must contain only strings.")
        if require_non_empty_items and not item.strip():
            raise ValueError(f"'{key}' must not contain empty strings.")
        result.append(item)
    return result


def _run_firewall_health(raw_args: Mapping[str, Any]) -> dict[str, Any]:
    if raw_args:
        unexpected = ", ".join(sorted(str(k) for k in raw_args))
        return _tool_result(
            {
                "error": "invalid_arguments",
                "message": f"Unexpected arguments: {unexpected}.",
            },
            is_error=True,
        )

    tool_policies_count = len(DEFAULT_TOOL_POLICIES)
    secret_patterns_count = len(_SECRET_PATTERNS)
    injection_detectors_count = sum(
        1 for pat in (_TOOL_POISONING_RE, _INDIRECT_INJECTION_RE) if pat is not None
    )
    canary_tokens_count = 0
    payload = {
        "status": "healthy",
        "server": SERVER_NAME,
        "version": SERVER_VERSION,
        "tool_policies_count": tool_policies_count,
        "secret_patterns_count": secret_patterns_count,
        "injection_detectors_count": injection_detectors_count,
        "active_rules_count": (
            tool_policies_count + secret_patterns_count + injection_detectors_count
        ),
        "canary_tokens_count": canary_tokens_count,
        "registered_tools": sorted(DEFAULT_TOOL_POLICIES.keys()),
        "hitl_token_version": HITL_TOKEN_VERSION,
        "default_hitl_ttl_seconds": DEFAULT_HITL_TTL_SECONDS,
        "production_mode": is_production_environment(),
        "hitl_secret_configured": bool(os.environ.get(HITL_SECRET_ENV, "").strip()),
    }
    return _tool_result(payload, is_error=False)


def _run_firewall_evaluate_call(raw_args: Mapping[str, Any]) -> dict[str, Any]:
    unexpected = sorted(set(raw_args.keys()) - _ALLOWED_EVAL_KEYS)
    if unexpected:
        return _tool_result(
            {
                "error": "invalid_arguments",
                "message": f"Unexpected arguments: {', '.join(unexpected)}.",
            },
            is_error=True,
        )

    try:
        tool_name = _require_non_empty_str(raw_args, "tool_name")
        call_id = _optional_non_empty_str(
            raw_args, "call_id", f"mcp-{secrets.token_hex(6)}"
        )
        protocol = _optional_str(raw_args, "protocol", "MCP")
        if protocol not in VALID_PROTOCOLS:
            raise ValueError("'protocol' must be 'MCP' or 'A2A->MCP'.")
        caller_id = _optional_non_empty_str(raw_args, "caller_id", "mcp-client")
        scopes_list = _optional_str_list(raw_args, "granted_scopes")
        granted_scopes = frozenset(scopes_list) if scopes_list is not None else frozenset()
        tool_metadata_desc = _optional_str(raw_args, "tool_metadata_desc", "")
        untrusted_context = _optional_str(raw_args, "untrusted_context", "")

        if "arguments" not in raw_args:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args["arguments"], dict):
            arguments = raw_args["arguments"]
        else:
            raise ValueError("'arguments' must be a JSON object.")

        if "estimated_cost_usd" not in raw_args:
            estimated_cost_usd = 0.0
        else:
            cost_raw = raw_args["estimated_cost_usd"]
            if isinstance(cost_raw, bool) or not isinstance(cost_raw, (int, float)):
                raise ValueError("'estimated_cost_usd' must be a finite number.")
            try:
                estimated_cost_usd = float(cost_raw)
            except OverflowError as exc:
                raise ValueError(
                    "'estimated_cost_usd' must be a finite number."
                ) from exc
            if not math.isfinite(estimated_cost_usd):
                raise ValueError("'estimated_cost_usd' must be a finite number.")

        hitl_token_raw = raw_args.get("hitl_token")
        if hitl_token_raw is not None and not isinstance(hitl_token_raw, str):
            raise ValueError("'hitl_token' must be a string or null.")
        hitl_nonce = _optional_str(raw_args, "hitl_nonce", "")

        registered_tools = _optional_str_list(
            raw_args, "registered_tools", require_non_empty_items=True
        )
    except (TypeError, ValueError) as exc:
        return _tool_result(
            {"error": "invalid_arguments", "message": str(exc)},
            is_error=True,
        )

    effective_policies = None
    if registered_tools is not None:
        allowed_names = set(registered_tools)
        effective_policies = {
            name: policy
            for name, policy in DEFAULT_TOOL_POLICIES.items()
            if name in allowed_names
        }

    req = McpCallRequest(
        call_id=call_id,
        protocol=protocol,
        caller_id=caller_id,
        granted_scopes=granted_scopes,
        tool_name=tool_name,
        tool_metadata_desc=tool_metadata_desc,
        arguments=arguments,
        untrusted_context=untrusted_context,
        estimated_cost_usd=estimated_cost_usd,
        hitl_token=hitl_token_raw,
        hitl_nonce=hitl_nonce,
    )

    try:
        verdict = evaluate_mcp_call(req, policies=effective_policies)
    except RuntimeError:
        _LOG.error("HITL secret resolution failed closed during evaluation.")
        return _tool_result(
            {
                "error": "hitl_configuration_error",
                "message": (
                    "HITL gate failed closed: server HITL secret is not configured."
                ),
            },
            is_error=True,
        )
    except Exception as exc:  # noqa: BLE001 - never leak raw tracebacks to MCP clients
        _LOG.error("Unexpected evaluation error (%s).", type(exc).__name__)
        return _tool_result(
            {
                "error": "evaluation_failed",
                "message": "Firewall evaluation failed.",
            },
            is_error=True,
        )

    response = dict(verdict)
    response["reasons"] = list(verdict.get("flags", ()))
    return _tool_result(response, is_error=False)


def handle_message(msg: Any) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 message and return a response or None."""
    if not isinstance(msg, dict):
        return _jsonrpc_error(None, ERR_INVALID_REQUEST, "Request must be a JSON object.")

    has_id = "id" in msg
    req_id = msg.get("id")
    if has_id and not _is_valid_id(req_id):
        return _jsonrpc_error(None, ERR_INVALID_REQUEST, "Invalid request id.")

    if msg.get("jsonrpc") != JSONRPC_VERSION:
        return _jsonrpc_error(
            req_id if has_id else None,
            ERR_INVALID_REQUEST,
            "Invalid or missing jsonrpc version; expected '2.0'.",
        )

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(
            req_id if has_id else None,
            ERR_INVALID_REQUEST,
            "Missing or invalid method name.",
        )

    params = msg.get("params")

    # Notifications carry no id and must never produce a response.
    if not has_id:
        if method == "notifications/initialized":
            return None
        return None

    if params is not None and not isinstance(params, dict):
        return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Params must be an object.")
    params_dict: dict[str, Any] = params if params is not None else {}

    if method == "initialize":
        requested = params_dict.get("protocolVersion")
        if requested is not None and not isinstance(requested, str):
            return _jsonrpc_error(
                req_id, ERR_INVALID_PARAMS, "protocolVersion must be a string."
            )
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return _jsonrpc_response(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_response(req_id, {})

    if method == "tools/list":
        return _jsonrpc_response(req_id, {"tools": list(TOOL_DEFINITIONS)})

    if method == "tools/call":
        tool_name = params_dict.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(
                req_id, ERR_INVALID_PARAMS, "Missing or invalid tool name."
            )
        arguments = params_dict.get("arguments", {})
        if not isinstance(arguments, dict):
            return _jsonrpc_error(
                req_id, ERR_INVALID_PARAMS, "Tool arguments must be an object."
            )

        if tool_name == "firewall_evaluate_call":
            return _jsonrpc_response(req_id, _run_firewall_evaluate_call(arguments))
        if tool_name == "firewall_health":
            return _jsonrpc_response(req_id, _run_firewall_health(arguments))
        return _jsonrpc_error(
            req_id, ERR_INVALID_PARAMS, f"Unknown tool: {tool_name}."
        )

    return _jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}.")


def _write_message(stdout: BinaryIO, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError:
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode(
            "utf-8"
        )
    stdout.write(encoded + b"\n")
    stdout.flush()


def _drain_line(stdin: BinaryIO) -> None:
    while True:
        chunk = stdin.readline(MAX_MESSAGE_BYTES)
        if not chunk or chunk.endswith(b"\n"):
            return


def serve_stdio(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
    in_stream = sys.stdin.buffer if stdin is None else stdin
    out_stream = sys.stdout.buffer if stdout is None else stdout

    while True:
        raw_line = in_stream.readline(MAX_MESSAGE_BYTES + 1)
        if not raw_line:
            return 0
        if len(raw_line) > MAX_MESSAGE_BYTES and not raw_line.endswith(b"\n"):
            _drain_line(in_stream)
            try:
                _write_message(
                    out_stream,
                    _jsonrpc_error(
                        None, ERR_INVALID_REQUEST, "Message exceeds maximum size."
                    ),
                )
            except OSError:
                return 0
            continue

        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            text = stripped.decode("utf-8")
            msg = json.loads(text, parse_constant=_reject_json_constant)
            if "\\u" in text:
                # Reject unpaired UTF-16 surrogates (RFC 8259 Section 8.1).
                json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8"
                )
        except (
            UnicodeDecodeError,
            UnicodeEncodeError,
            json.JSONDecodeError,
            ValueError,
            RecursionError,
        ):
            response: dict[str, Any] | None = _jsonrpc_error(
                None, ERR_PARSE, "Parse error: invalid JSON."
            )
        else:
            try:
                response = handle_message(msg)
            except Exception as exc:  # noqa: BLE001 - keep protocol error clean
                _LOG.error("Unhandled request error (%s).", type(exc).__name__)
                if isinstance(msg, dict) and "id" not in msg:
                    response = None
                else:
                    err_id = (
                        msg["id"]
                        if isinstance(msg, dict) and _is_valid_id(msg.get("id"))
                        else None
                    )
                    response = _jsonrpc_error(
                        err_id, ERR_INTERNAL, "Internal server error."
                    )

        if response is not None:
            try:
                _write_message(out_stream, response)
            except OSError:
                return 0


def main() -> int:
    _configure_logging()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
