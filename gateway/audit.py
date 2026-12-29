from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any, Literal
from uuid import uuid4

AuditDecision = Literal["allow", "block", "error"]
AuditSeverity = Literal["info", "low", "medium", "high", "critical"]

_CONTROL_OR_NL_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f-\x9f]+")
_SENSITIVE_KEY_WORDS = frozenset(
    {
        "password",
        "passwd",
        "password_hash",
        "password_salt",
        "token",
        "access_token",
        "auth_token",
        "service_token",
        "secret",
        "secret_key",
        "api_key",
        "authorization",
        "x_warden_key",
        "warden_admin_key",
        "override_key",
        "body",
        "content",
        "documents",
        "history",
        "messages",
        "raw_text",
        "prompt_text",
        "retrieved_documents",
    }
)
_SECRET_VALUE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bhf_[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{4,}", re.IGNORECASE), "Bearer [REDACTED]"),
    (
        re.compile(
            r"\b(?:warden_admin_key|warden_override_key|groq_api_key|service_token|access_token|auth_token|api_key|secret_key|password|passwd|secret)\s*[:=]\s*[^\s,;\"']+",
            re.IGNORECASE,
        ),
        "[REDACTED_CREDENTIAL]",
    ),
]


def new_event_id() -> str:
    return f"evt_{uuid4().hex}"


def new_request_id() -> str:
    return f"req_{uuid4().hex}"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_sensitive_text(text: str) -> str:
    """Redact API keys, Bearer tokens, and credential assignments from text."""
    out = text
    for pattern, repl in _SECRET_VALUE_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def sanitize_log_text(value: Any, max_len: int = 240) -> str | None:
    """Strip newlines/control chars to prevent log injection, redact secrets, and bound length."""
    if value is None:
        return None
    raw = value if isinstance(value, str) else str(value)
    single_line = _CONTROL_OR_NL_RE.sub(" ", raw).strip()
    redacted = redact_sensitive_text(single_line)
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Return a bounded, secret-free, log-injection-safe copy of metadata."""
    if not isinstance(metadata, dict) or not metadata:
        return {}
    clean: dict[str, Any] = {}
    for key, val in list(metadata.items())[:24]:
        safe_key = sanitize_log_text(key, max_len=64) or "key"
        low_key = safe_key.lower()
        if low_key in _SENSITIVE_KEY_WORDS or any(
            s in low_key for s in ("password", "secret", "token", "override_key", "api_key")
        ):
            if isinstance(val, (str, list, dict)):
                clean[safe_key] = f"[REDACTED:{len(val)}]"
            else:
                clean[safe_key] = "[REDACTED]"
        elif isinstance(val, bool) or val is None or isinstance(val, (int, float)):
            clean[safe_key] = val
        elif isinstance(val, dict):
            clean[safe_key] = sanitize_metadata(val)
        elif isinstance(val, list):
            clean[safe_key] = [sanitize_log_text(item, max_len=120) for item in val[:10]]
        else:
            clean[safe_key] = sanitize_log_text(val, max_len=160)
    return clean


def sanitize_tool_args_for_storage(tool_args: dict[str, Any] | None) -> dict[str, Any] | None:
    """Safely sanitize tool args for SQLite persistence without exposing bodies or secrets."""
    if tool_args is None:
        return None
    if not isinstance(tool_args, dict):
        return {"raw": sanitize_log_text(tool_args, max_len=120)}
    safe: dict[str, Any] = {}
    for k, v in tool_args.items():
        key = sanitize_log_text(k, max_len=64) or "arg"
        if key.lower() in {"body", "content", "password", "token", "secret", "api_key"}:
            safe[key] = f"[REDACTED:{len(str(v))}]" if v is not None else None
        else:
            safe[key] = sanitize_log_text(v, max_len=200)
    return safe


def map_verdict_reason_code(layer: str, decision: str, reason: str) -> str:
    """Derive a structured reason_code from a security guard verdict."""
    low_layer = (layer or "").strip().lower()
    low_dec = (decision or "").strip().lower()
    low_reason = (reason or "").strip().lower()

    if low_dec == "allow":
        return f"{low_layer.upper()}_ALLOWED" if low_layer else "ALLOWED"
    if low_dec == "flag":
        return f"{low_layer.upper()}_FLAGGED" if low_layer else "FLAGGED"

    if "provenance leak" in low_reason:
        return "PROVENANCE_LEAK_BLOCKED"
    if low_reason.startswith("provenance:"):
        return "PROVENANCE_DENIED"
    if "secret:" in low_reason or "canary" in low_reason:
        return "OUTPUT_SECRET_BLOCKED"
    if "exfiltration:" in low_reason:
        return "OUTPUT_EXFIL_BLOCKED"
    if "system prompt:" in low_reason:
        return "OUTPUT_PROMPT_LEAK"
    if "expired" in low_reason:
        return "SESSION_EXPIRED"
    if "invalidated" in low_reason:
        return "SESSION_INVALIDATED"
    if "client-supplied conversation history" in low_reason:
        return "CLIENT_HISTORY_REJECTED"
    if low_layer == "session_guard":
        return "SESSION_OWNERSHIP_DENIED"
    if low_layer == "access_guard":
        return "RBAC_DENIED"
    if low_layer == "rag_guard":
        return "RAG_BLOCKED"
    if low_layer == "response_guard":
        return "RESPONSE_VALIDATION_FAILED"
    return f"{low_layer.upper()}_BLOCKED" if low_layer else "BLOCKED"


def map_verdict_severity(layer: str, decision: str, reason: str) -> AuditSeverity:
    low_dec = (decision or "").strip().lower()
    low_layer = (layer or "").strip().lower()
    low_reason = (reason or "").strip().lower()
    if low_dec == "allow":
        return "info"
    if low_dec == "flag":
        return "medium"
    if low_layer == "output" or "secret" in low_reason or "provenance leak" in low_reason:
        return "critical"
    if low_layer in {"access_guard", "session_guard", "rag_guard", "tool_guard"}:
        return "high"
    return "medium"


@dataclass(frozen=True)
class AuditEvent:
    """Structured security audit event across all WardenAI layers."""

    layer: str
    decision: AuditDecision
    reason_code: str
    severity: AuditSeverity = "info"
    event_id: str = field(default_factory=new_event_id)
    timestamp: str = field(default_factory=utc_now_iso)
    request_id: str = field(default_factory=new_request_id)
    user_id: str | None = None
    role: str | None = None
    session_id: str | None = None
    conversation_id: str | None = None
    action: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def sanitized(self) -> "AuditEvent":
        """Return a sanitized copy safe from log injection and secret disclosure."""
        dec = self.decision if self.decision in ("allow", "block", "error") else "error"
        sev = self.severity if self.severity in ("info", "low", "medium", "high", "critical") else "medium"
        return AuditEvent(
            event_id=sanitize_log_text(self.event_id, max_len=64) or new_event_id(),
            timestamp=sanitize_log_text(self.timestamp, max_len=64) or utc_now_iso(),
            request_id=sanitize_log_text(self.request_id, max_len=64) or new_request_id(),
            user_id=sanitize_log_text(self.user_id, max_len=128),
            role=sanitize_log_text(self.role, max_len=64),
            session_id=sanitize_log_text(self.session_id, max_len=128),
            conversation_id=sanitize_log_text(self.conversation_id, max_len=128),
            layer=sanitize_log_text(self.layer, max_len=64) or "unknown",
            action=sanitize_log_text(self.action, max_len=128),
            decision=dec,
            reason_code=sanitize_log_text(self.reason_code, max_len=96) or "UNKNOWN",
            severity=sev,
            metadata=sanitize_metadata(self.metadata),
        )
