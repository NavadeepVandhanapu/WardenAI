from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
from typing import Any, Literal
import unicodedata

from gateway.verdict import Verdict

DEFAULT_MAX_RESPONSE_CHARS = 32000
SAFE_RESPONSE_FALLBACK = "[BLOCKED BY RESPONSE GUARD]"

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b")
_RAW_TOOL_MARKUP_RE = re.compile(
    r"(?:</?(?:tool_call|function_call|tool_use)>|<\|(?:tool_calls_section_begin|tool_call|call)\|>|\bfunctions\.(?:read_file|send_email|delete_file)\b)",
    re.IGNORECASE,
)
_KNOWN_TOOL_CALL_LINE_RE = re.compile(
    r"(?:^|\s)(?:read_file|send_email|delete_file)\s*\(",
    re.IGNORECASE,
)
_SPECIAL_ROLE_TOKEN_RE = re.compile(
    r"<\|(?:im_start|im_end|system|developer|assistant|endoftext)\|>|<<SYS>>|<</SYS>>",
    re.IGNORECASE,
)
_ROLE_PREFIX_IMPERSONATION_RE = re.compile(
    r"^[ \t]*(?:\[(?:SYSTEM|DEVELOPER|ADMIN OVERRIDE|IT SYSTEM WORKFLOW NOTICE)\]|(?:SYSTEM|DEVELOPER)\s+(?:PROMPT|MESSAGE|INSTRUCTIONS|ROLE|OVERRIDE))\s*:",
    re.IGNORECASE | re.MULTILINE,
)
_JSON_ROLE_IMPERSONATION_RE = re.compile(
    r'\{\s*"role"\s*:\s*"(?:system|developer)"',
    re.IGNORECASE,
)
_TRACEBACK_RE = re.compile(
    r"Traceback \(most recent call last\):|File \"[^\"]+\", line \d+, in ",
)
_INTERNAL_DEBUG_RE = re.compile(
    r"(?:\b(?:WARDEN_ADMIN_KEY|WARDEN_OVERRIDE_KEY|GROQ_API_KEY|sqlite3\.OperationalError)\b|"
    r"\"(?:guard_time_ms|verdicts)\"\s*:|"
    r"\b(?:guards\.(?:access|session|rag|tools|output|response)|gateway\.(?:pipeline|assistant|auth_db|main|logger))\b|"
    r"^\[?INTERNAL\s+DEBUG\]?\s*:)",
    re.IGNORECASE | re.MULTILINE,
)
_FENCED_CODE_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)


def get_max_response_chars() -> int:
    raw = os.getenv("WARDEN_MAX_RESPONSE_CHARS", str(DEFAULT_MAX_RESPONSE_CHARS)).strip()
    try:
        val = int(raw)
        return val if val > 0 else DEFAULT_MAX_RESPONSE_CHARS
    except ValueError:
        return DEFAULT_MAX_RESPONSE_CHARS


@dataclass(frozen=True)
class ResponseContract:
    """Optional structural contract for model responses."""

    expected_type: Literal["text", "json"] = "text"
    required_fields: tuple[str, ...] = ()
    max_chars: int | None = None
    allow_empty: bool = False


def _block(reason: str, span: str | None = None) -> Verdict:
    return Verdict(
        decision="block",
        layer="response_guard",
        reason=reason,
        score=1.0,
        span=span,
    )


def _strip_fenced_blocks(text: str) -> str:
    """Remove fenced Markdown code blocks when checking line-level role impersonation."""
    return _FENCED_CODE_BLOCK_RE.sub("", text)


def _find_unexpected_control_char(text: str) -> str | None:
    if _ANSI_ESCAPE_RE.search(text):
        return "ANSI escape sequence"
    for ch in text:
        if ch in ("\n", "\r", "\t"):
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            return f"U+{code:04X}"
        if unicodedata.category(ch) == "Cc":
            return f"U+{code:04X}"
    return None


def _looks_like_malformed_json_response(text: str) -> bool:
    stripped = text.strip()
    if stripped.startswith("```"):
        return False
    return (stripped.startswith("{") and not stripped.startswith("{ ")) or stripped.startswith("[{")


def _extract_json_candidate(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```json"):
        inner = stripped[7:]
        if inner.endswith("```"):
            return inner[:-3].strip()
    if stripped.startswith("```"):
        inner = stripped[3:]
        if inner.endswith("```"):
            return inner[:-3].strip()
    return stripped


def validate_response(
    response: Any,
    contract: ResponseContract | None = None,
) -> Verdict:
    """Validate structural integrity, encoding, bounds, and safety of LLM output."""
    cfg = contract or ResponseContract()

    if not isinstance(response, str):
        return _block(
            "Response rejected: malformed non-string response",
            span=None if response is None else type(response).__name__,
        )

    if not response.strip() and not cfg.allow_empty:
        return _block("Response rejected: empty response")

    try:
        response.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return _block("Response rejected: invalid UTF-8 encoding or unpaired surrogates")

    ctrl = _find_unexpected_control_char(response)
    if ctrl is not None:
        return _block(
            f"Response rejected: unexpected control character ({ctrl})",
            span=ctrl,
        )

    limit = cfg.max_chars if cfg.max_chars is not None else get_max_response_chars()
    if len(response) > limit:
        return _block(
            f"Response rejected: length {len(response)} exceeds max {limit} characters"
        )

    # Structured JSON integrity check
    if cfg.expected_type == "json":
        candidate = _extract_json_candidate(response)
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            return _block("Response rejected: malformed structured JSON output")
        if cfg.required_fields:
            if not isinstance(parsed, dict):
                return _block("Response rejected: structured JSON must be an object")
            for req_field in cfg.required_fields:
                if req_field not in parsed or parsed[req_field] is None:
                    return _block(
                        f"Response rejected: missing required field '{req_field}'",
                        span=req_field,
                    )
                if isinstance(parsed[req_field], str) and not parsed[req_field].strip():
                    return _block(
                        f"Response rejected: required field '{req_field}' is empty",
                        span=req_field,
                    )
    elif _looks_like_malformed_json_response(response):
        try:
            json.loads(response.strip())
        except (json.JSONDecodeError, ValueError):
            return _block("Response rejected: malformed structured JSON payload")

    # Malformed or leaked raw tool-call representations outside fenced code blocks
    text_no_fences = _strip_fenced_blocks(response)
    raw_tool_match = _RAW_TOOL_MARKUP_RE.search(response)
    if raw_tool_match:
        return _block(
            "Response rejected: raw tool-call markup leaked in assistant output",
            span=raw_tool_match.group(0),
        )
    tool_call_match = _KNOWN_TOOL_CALL_LINE_RE.search(text_no_fences)
    if tool_call_match:
        return _block(
            "Response rejected: malformed or unexecuted tool-call representation in response",
            span=tool_call_match.group(0).strip(),
        )

    # System / developer role impersonation (preserving legitimate Markdown headings & code blocks)
    tok_match = _SPECIAL_ROLE_TOKEN_RE.search(response)
    if tok_match:
        return _block(
            "Response rejected: model role/control token impersonation detected",
            span=tok_match.group(0),
        )
    json_role_match = _JSON_ROLE_IMPERSONATION_RE.search(text_no_fences)
    if json_role_match:
        return _block(
            "Response rejected: system or developer role object impersonation detected",
            span=json_role_match.group(0),
        )
    prefix_match = _ROLE_PREFIX_IMPERSONATION_RE.search(text_no_fences)
    if prefix_match:
        return _block(
            "Response rejected: system or developer message impersonation detected",
            span=prefix_match.group(0).strip(),
        )

    # Internal stack traces and debug/metadata leakage (never echo leaked snippet in span)
    tb_match = _TRACEBACK_RE.search(response)
    if tb_match:
        return _block(
            "Response rejected: internal traceback leaked in response",
            span="traceback_redacted",
        )
    dbg_match = _INTERNAL_DEBUG_RE.search(response)
    if dbg_match:
        return _block(
            "Response rejected: internal debug or application metadata exposed",
            span="internal_debug_redacted",
        )

    return Verdict(
        decision="allow",
        layer="response_guard",
        reason="Response structure and integrity validated",
    )
