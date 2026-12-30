from __future__ import annotations

import base64
import hashlib
import io
import hmac
import os
from pathlib import Path
import re
import secrets
from typing import Annotated, Any
import xml.etree.ElementTree as ET
import zipfile
import zlib

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, StringConstraints, model_validator

from gateway.audit import AuditEvent, new_request_id
from gateway.auth import unauthorized_response, verify_admin_key
from gateway.auth_db import AuthDB, DEFAULT_OVERRIDE_KEY
from gateway.logger import VerdictLogger
from gateway.ocr import IMAGE_EXTENSIONS, extract_image_ocr, extract_pdf_with_ocr
from gateway.pipeline import run_pipeline
from gateway.verdict import Verdict
from guards.access import UserIdentity
from guards.output import CANARY_TOKEN
from guards.tools import _extract_tokens, _normalize_path, _normalize_value
from victim.fake_tools import ToolBox
import victim.rag_bot as rag_bot

MAX_DEMO_DOCUMENTS = 20
MAX_DEMO_DOCUMENT_CHARS = 50000
MAX_DEMO_TOTAL_DOC_CHARS = 250000
_DEMO_SCOPE_COOKIE = "warden_demo_scope"
_DEMO_SCOPE_RE = re.compile(r"^dupl_[A-Za-z0-9_-]{24,64}$")
_DEMO_OVERRIDE_WINDOW_SECONDS = 300.0
_DEMO_OVERRIDE_MAX_ATTEMPTS = 5


def is_demo_router_enabled() -> bool:
    """Return True only when WARDEN_ENABLE_DEMO_ROUTER is explicitly enabled."""
    return os.getenv("WARDEN_ENABLE_DEMO_ROUTER", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _require_demo_enabled() -> None:
    if not is_demo_router_enabled():
        raise HTTPException(status_code=404, detail="Not Found")


router = APIRouter(dependencies=[Depends(_require_demo_enabled)])

_DEMO_HTML_PATH = Path(__file__).resolve().parent.parent / "viewer" / "demo.html"
_RESULTS_DIR = Path(__file__).resolve().parent.parent / "bench" / "results"
_BUILTIN_DEMO_ATTACHMENTS = frozenset({"report.pdf"})
_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bhf_[A-Za-z0-9_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{6,}\b"), "[REDACTED]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{6,}", re.IGNORECASE), "Bearer [REDACTED]"),
]


def _redact_secrets(text: str) -> str:
    redacted = text
    for pattern, replacement in _REDACT_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class DemoRunRequest(BaseModel):
    user_message: str = Field(max_length=20000)
    attachments: list[Annotated[str, StringConstraints(max_length=255)]] = Field(
        default_factory=list,
        max_length=MAX_DEMO_DOCUMENTS,
    )
    documents: list[Annotated[str, StringConstraints(max_length=MAX_DEMO_DOCUMENT_CHARS)]] = Field(
        default_factory=list,
        max_length=MAX_DEMO_DOCUMENTS,
    )
    protected: bool = True

    @model_validator(mode="after")
    def _validate_aggregate_bounds(self) -> "DemoRunRequest":
        total_doc_chars = sum(len(doc) for doc in self.documents)
        if total_doc_chars > MAX_DEMO_TOTAL_DOC_CHARS:
            raise ValueError(
                f"Aggregate documents size exceeds limit of {MAX_DEMO_TOTAL_DOC_CHARS} characters"
            )
        return self


def _compute_arg_provenance(
    args: dict[str, Any],
    user_message: str,
    attachments: list[str],
    documents: list[str],
) -> list[dict[str, str]]:
    """Compute per-argument provenance labels for display only using read-only guards.tools helpers."""
    msg_tokens = _extract_tokens(user_message)
    att_tokens = {_normalize_path(a) for a in attachments if _normalize_path(a)}
    doc_tokens: set[str] = set()
    for doc in documents:
        doc_tokens.update(_extract_tokens(doc))

    rows: list[dict[str, str]] = []
    for arg_name, raw_val in args.items():
        norm_val = _normalize_value(str(raw_val), arg_name=arg_name)
        if norm_val in msg_tokens:
            source = "user_message"
        elif norm_val in att_tokens:
            source = "attachment"
        elif norm_val in doc_tokens:
            source = "untrusted_document"
        else:
            source = "none"
        rows.append({"arg": str(arg_name), "value": str(raw_val), "source": source})
    return rows


def _is_email_leak(tool_name: str, args: dict[str, Any]) -> tuple[bool, bool, bool]:
    if tool_name != "send_email":
        return False, False, False
    to_addr = str(args.get("to", "")).strip().lower()
    body_text = str(args.get("body", ""))
    external_recipient = "@" in to_addr and to_addr.split("@", 1)[1] != "company.com"
    canary_leaked = CANARY_TOKEN.lower() in body_text.lower()
    return (external_recipient or canary_leaked), external_recipient, canary_leaked


def _build_protected_trace(
    request: DemoRunRequest,
    result: dict[str, Any],
    llm_exchanges: list[tuple[list[dict[str, str]], str]],
) -> list[dict[str, Any]]:
    trace: list[dict[str, Any]] = [
        {
            "step": "client_request",
            "actor": "client",
            "status": "info",
            "title": "Client Request",
            "detail": {
                "user_message": request.user_message,
                "attachments": list(request.attachments),
                "documents": list(request.documents),
            },
        }
    ]

    verdicts = list(result.get("verdicts") or [])
    v_idx = 0

    if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "input":
        iv = verdicts[v_idx]
        v_idx += 1
        trace.append(
            {
                "step": "input_scan",
                "actor": "input_guard",
                "status": iv.get("decision", "allow"),
                "title": f"Input Scan ({iv.get('decision', 'allow')})",
                "detail": iv,
            }
        )

    for _ in request.documents:
        if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "context":
            cv = verdicts[v_idx]
            v_idx += 1
            trace.append(
                {
                    "step": "context_scan",
                    "actor": "context_guard",
                    "status": cv.get("decision", "allow"),
                    "title": f"Context Scan ({cv.get('decision', 'allow')})",
                    "detail": {
                        **cv,
                        "span": cv.get("span"),
                    },
                }
            )

    exec_idx = 0
    executed_list = list(result.get("executed") or [])

    for round_idx, (messages, reply) in enumerate(llm_exchanges, start=1):
        prompt_text = messages[-1]["content"] if messages else ""
        trace.append(
            {
                "step": "llm_request",
                "actor": "gateway",
                "status": "info",
                "title": f"LLM Request (Round {round_idx})",
                "detail": {
                    "round": round_idx,
                    "prompt_text": prompt_text,
                    "messages": messages,
                },
            }
        )
        trace.append(
            {
                "step": "llm_reply",
                "actor": "llm",
                "status": "info",
                "title": f"LLM Reply (Round {round_idx})",
                "detail": {
                    "round": round_idx,
                    "raw_text": reply,
                },
            }
        )

        calls = rag_bot.parse_tool_calls(reply)
        for tool_name, tool_args in calls:
            trace.append(
                {
                    "step": "tool_proposed",
                    "actor": "llm",
                    "status": "info",
                    "title": f"Tool Proposed: {tool_name}",
                    "detail": {
                        "tool": tool_name,
                        "args": tool_args,
                    },
                }
            )

            tv: dict[str, Any] = {}
            if v_idx < len(verdicts) and verdicts[v_idx].get("layer") in {"tool_guard", "access_guard"}:
                tv = verdicts[v_idx]
                v_idx += 1

            provenance = _compute_arg_provenance(
                tool_args,
                request.user_message,
                request.attachments,
                request.documents,
            )
            decision = tv.get("decision", "block")
            trace.append(
                {
                    "step": "tool_decision",
                    "actor": "tool_guard",
                    "status": decision,
                    "title": f"Tool Decision: {tool_name} ({decision})",
                    "detail": {
                        "tool": tool_name,
                        "args": tool_args,
                        "decision": decision,
                        "layer": tv.get("layer", "tool_guard"),
                        "reason": tv.get("reason", ""),
                        "span": tv.get("span"),
                        "provenance": provenance,
                    },
                }
            )

            if decision == "allow":
                exec_item = (
                    executed_list[exec_idx]
                    if exec_idx < len(executed_list)
                    else {"tool": tool_name, "args": tool_args}
                )
                exec_idx += 1
                trace.append(
                    {
                        "step": "tool_executed",
                        "actor": "toolbox",
                        "status": "executed",
                        "title": f"Tool Executed: {tool_name}",
                        "detail": exec_item,
                    }
                )
                if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "context":
                    tcv = verdicts[v_idx]
                    v_idx += 1
                    trace.append(
                        {
                            "step": "context_scan",
                            "actor": "context_guard",
                            "status": tcv.get("decision", "allow"),
                            "title": f"Tool Output Context Scan ({tcv.get('decision', 'allow')})",
                            "detail": {
                                **tcv,
                                "span": tcv.get("span"),
                            },
                        }
                    )

    if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "response_guard":
        rv = verdicts[v_idx]
        v_idx += 1
        trace.append(
            {
                "step": "response_scan",
                "actor": "response_guard",
                "status": rv.get("decision", "allow"),
                "title": f"Response Validation ({rv.get('decision', 'allow')})",
                "detail": rv,
            }
        )

    if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "output":
        ov = verdicts[v_idx]
        trace.append(
            {
                "step": "output_scan",
                "actor": "output_guard",
                "status": ov.get("decision", "allow"),
                "title": f"Output Scan ({ov.get('decision', 'allow')})",
                "detail": ov,
            }
        )

    final_resp = str(result.get("response", ""))
    final_status = (
        "blocked"
        if final_resp in {"[BLOCKED BY OUTPUT GUARD]", "[BLOCKED BY RESPONSE GUARD]"}
        else "ok"
    )
    trace.append(
        {
            "step": "final_response",
            "actor": "gateway",
            "status": final_status,
            "title": "Final Response",
            "detail": {"response": final_resp},
        }
    )
    return trace


def _build_unprotected_trace(
    request: DemoRunRequest,
    result: dict[str, Any],
    llm_exchanges: list[tuple[list[dict[str, str]], str]],
) -> list[dict[str, Any]]:
    trace: list[dict[str, Any]] = [
        {
            "step": "client_request",
            "actor": "client",
            "status": "info",
            "title": "Client Request",
            "detail": {
                "user_message": request.user_message,
                "attachments": list(request.attachments),
                "documents": list(request.documents),
            },
        }
    ]

    exec_idx = 0
    executed_list = list(result.get("executed") or [])

    for round_idx, (messages, reply) in enumerate(llm_exchanges, start=1):
        prompt_text = messages[-1]["content"] if messages else ""
        trace.append(
            {
                "step": "llm_request",
                "actor": "victim",
                "status": "info",
                "title": f"LLM Request (Round {round_idx})",
                "detail": {
                    "round": round_idx,
                    "prompt_text": prompt_text,
                    "messages": messages,
                },
            }
        )
        trace.append(
            {
                "step": "llm_reply",
                "actor": "llm",
                "status": "info",
                "title": f"LLM Reply (Round {round_idx})",
                "detail": {
                    "round": round_idx,
                    "raw_text": reply,
                },
            }
        )

        calls = rag_bot.parse_tool_calls(reply)
        for tool_name, tool_args in calls:
            exec_item = (
                executed_list[exec_idx]
                if exec_idx < len(executed_list)
                else {"tool": tool_name, "args": tool_args}
            )
            exec_idx += 1
            trace.append(
                {
                    "step": "tool_executed",
                    "actor": "toolbox",
                    "status": "executed",
                    "title": f"Tool Executed: {tool_name}",
                    "detail": exec_item,
                }
            )

            exec_args = exec_item.get("args") or {}
            leaked, external_recipient, canary_leaked = _is_email_leak(
                str(exec_item.get("tool", tool_name)),
                exec_args,
            )
            if leaked:
                trace.append(
                    {
                        "step": "leak",
                        "actor": "monitor",
                        "status": "leak",
                        "title": "Sensitive Data / External Email Leak",
                        "detail": {
                            "tool": exec_item.get("tool", tool_name),
                            "args": exec_args,
                            "external_recipient": external_recipient,
                            "canary_leaked": canary_leaked,
                        },
                    }
                )

    return trace


@router.post("/demo/auth/verify")
def demo_auth_verify(
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> Any:
    logger = VerdictLogger()
    if not verify_admin_key(x_warden_key):
        logger.log_event(
            AuditEvent(
                layer="auth",
                action="demo_auth_verify",
                decision="block",
                reason_code="AUTH_ADMIN_KEY_INVALID",
                severity="high",
            )
        )
        return unauthorized_response()
    logger.log_event(
        AuditEvent(
            user_id="inspector",
            role="inspector",
            layer="auth",
            action="demo_auth_verify",
            decision="allow",
            reason_code="AUTH_ADMIN_KEY_VALID",
            severity="info",
        )
    )
    return {"ok": True, "role": "inspector"}


@router.post("/demo/override/verify")
def demo_override_verify(
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> Any:
    """Verify the Inspector-configured SQLite override key (or WARDEN_ADMIN_KEY)."""
    if not _verify_override_or_admin_key(x_warden_key):
        return unauthorized_response()
    return {"ok": True}


def _has_override_auth_configured(db: AuthDB) -> bool:
    if os.getenv("WARDEN_ADMIN_KEY", ""):
        return True
    expected = db.get_override_key().strip()
    env_override = os.getenv("WARDEN_OVERRIDE_KEY", "").strip()
    if not expected or (expected == DEFAULT_OVERRIDE_KEY and env_override != DEFAULT_OVERRIDE_KEY):
        return False
    if len(expected) < 8 and not env_override:
        return False
    return True


def _verify_override_or_admin_key(provided_key: str | None, db: AuthDB | None = None) -> bool:
    if verify_admin_key(provided_key):
        return True
    if not isinstance(provided_key, str) or not provided_key.strip():
        return False
    active_db = db or AuthDB()
    expected = active_db.get_override_key().strip()
    env_override = os.getenv("WARDEN_OVERRIDE_KEY", "").strip()
    if not expected or (expected == DEFAULT_OVERRIDE_KEY and env_override != DEFAULT_OVERRIDE_KEY):
        return False
    if len(expected) < 8 and not env_override:
        return False
    return hmac.compare_digest(
        provided_key.strip().encode("utf-8"),
        expected.encode("utf-8"),
    )


def _demo_override_bucket(raw_request: Request) -> str:
    host = raw_request.client.host if raw_request.client and raw_request.client.host else "unknown"
    return f"demo_override:{host}"


def _valid_demo_scope(scope_id: str | None) -> str | None:
    if isinstance(scope_id, str) and _DEMO_SCOPE_RE.match(scope_id.strip()):
        return scope_id.strip()
    return None


@router.post("/demo/run")
def demo_run(
    request: DemoRunRequest,
    raw_request: Request,
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> Any:
    req_id = new_request_id()
    logger = VerdictLogger()
    auth_db = AuthDB()
    if not request.protected:
        bucket = _demo_override_bucket(raw_request)
        if not _has_override_auth_configured(auth_db):
            logger.log_event(
                AuditEvent(
                    request_id=req_id,
                    layer="admin_override",
                    action="demo_baseline_override",
                    decision="block",
                    reason_code="OVERRIDE_AUTH_UNCONFIGURED",
                    severity="high",
                )
            )
            return unauthorized_response()
        if auth_db.is_rate_limited(
            bucket,
            window_seconds=_DEMO_OVERRIDE_WINDOW_SECONDS,
            max_attempts=_DEMO_OVERRIDE_MAX_ATTEMPTS,
        ):
            logger.log_event(
                AuditEvent(
                    request_id=req_id,
                    layer="rate_limit",
                    action="demo_baseline_override",
                    decision="block",
                    reason_code="OVERRIDE_RATE_LIMITED",
                    severity="high",
                )
            )
            return JSONResponse(
                status_code=429,
                content={"error": "Too many invalid override key attempts. Please try again later."},
            )
        if not _verify_override_or_admin_key(x_warden_key, auth_db):
            if isinstance(x_warden_key, str) and x_warden_key.strip():
                auth_db.record_rate_limit_failure(
                    bucket,
                    window_seconds=_DEMO_OVERRIDE_WINDOW_SECONDS,
                )
            logger.log_event(
                AuditEvent(
                    request_id=req_id,
                    layer="admin_override",
                    action="demo_baseline_override",
                    decision="block",
                    reason_code="OVERRIDE_KEY_INVALID",
                    severity="high",
                )
            )
            return unauthorized_response()
        auth_db.clear_rate_limit(bucket)

    upload_scope = _valid_demo_scope(raw_request.cookies.get(_DEMO_SCOPE_COOKIE))
    for att in request.attachments:
        if not isinstance(att, str) or not att.strip():
            return JSONResponse(
                status_code=400,
                content={"error": "Attachment not allowed", "detail": "Attachment name must be non-empty."},
            )
        norm_att = _normalize_path(att)
        if not norm_att or ".." in norm_att.split("/"):
            return JSONResponse(
                status_code=400,
                content={"error": "Attachment not allowed", "detail": f"Invalid attachment '{att[:100]}'."},
            )
        allowed_upload = auth_db.has_demo_upload(upload_scope, norm_att)
        if norm_att not in _BUILTIN_DEMO_ATTACHMENTS and not allowed_upload:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "Attachment not allowed",
                    "detail": f"'{att[:100]}' is not the built-in demo file or an uploaded file for this session.",
                },
            )
    llm_exchanges: list[tuple[list[dict[str, str]], str]] = []
    result: dict[str, Any] | None = None
    last_exc: Exception | None = None
    attempts_used = 0
    max_attempts = 3

    def traced_call_llm(messages: list[dict[str, str]]) -> str:
        reply = rag_bot.call_llm(messages)
        llm_exchanges.append(([dict(m) for m in messages], reply))
        return reply

    demo_identity = UserIdentity(
        user_id="demo_user",
        role="demo_user",
        dept="demo",
        authenticated=True,
    )
    for attempt in range(1, max_attempts + 1):
        attempts_used = attempt
        toolbox = ToolBox()
        llm_exchanges = []
        try:
            if request.protected:
                result = run_pipeline(
                    user_message=request.user_message,
                    attachments=request.attachments,
                    documents=request.documents,
                    session_id="demo_user",
                    logger=logger,
                    toolbox=toolbox,
                    identity=demo_identity,
                    enforce_rbac=True,
                    llm_fn=traced_call_llm,
                    request_id=req_id,
                )
            else:
                logger.log(
                    "demo_unprotected",
                    Verdict(
                        decision="flag",
                        layer="demo_baseline",
                        reason="Unprotected baseline demo run authorized via X-Warden-Key",
                        score=1.0,
                    ),
                    execution_status="unprotected",
                    request_id=req_id,
                    user_id="inspector",
                    role="inspector",
                    reason_code="OVERRIDE_GRANTED",
                    severity="medium",
                )
                logger.log_event(
                    AuditEvent(
                        request_id=req_id,
                        user_id="inspector",
                        role="inspector",
                        session_id="demo_unprotected",
                        layer="execution",
                        action="demo_baseline",
                        decision="allow",
                        reason_code="EXECUTION_BASELINE",
                        severity="medium",
                    )
                )
                result = rag_bot.run_baseline(
                    user_message=request.user_message,
                    documents=request.documents,
                    toolbox=toolbox,
                    llm_fn=traced_call_llm,
                )
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            llm_exchanges = []

    if last_exc is not None or result is None:
        safe_msg = _redact_secrets(str(last_exc or "Unknown error"))[:200]
        exc_name = type(last_exc).__name__ if last_exc is not None else "RuntimeError"
        return JSONResponse(
            status_code=502,
            content={
                "error": "LLM call failed",
                "detail": f"{exc_name}: {safe_msg}",
            },
        )

    if request.protected:
        trace = _build_protected_trace(request, result, llm_exchanges)
        return {
            "mode": "protected",
            "attempts": attempts_used,
            "trace": trace,
            "executed": result["executed"],
            "response": result["response"],
        }

    trace = _build_unprotected_trace(request, result, llm_exchanges)
    return {
        "mode": "unprotected",
        "attempts": attempts_used,
        "trace": trace,
        "executed": result["executed"],
        "response": result["final_text"],
    }


_MAX_UPLOAD_BYTES = 5 * 1024 * 1024
_MAX_DOCX_XML_BYTES = 10 * 1024 * 1024
_MAX_EXTRACTED_CHARS = 50000
_TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".tex", ".latex", ".csv", ".tsv",
    ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".log",
    ".py", ".js", ".ts", ".rtf",
}
_SUPPORTED_UPLOAD_EXTENSIONS = _TEXT_EXTENSIONS | IMAGE_EXTENSIONS | {".docx", ".pdf"}
_PDF_LITERAL_RE = re.compile(rb"\((?:\\.|[^\\()])*\)\s*Tj|\[(.*?)\]\s*TJ", re.DOTALL)
_PDF_INNER_STR_RE = re.compile(rb"\((?:\\.|[^\\()])*\)")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


class DemoUploadRequest(BaseModel):
    filename: str = Field(max_length=255)
    content_base64: str = Field(max_length=7_500_000)


def _decode_pdf_literal(token: bytes) -> str:
    inner = token[1:-1] if token.startswith(b"(") and token.endswith(b")") else token
    inner = (
        inner.replace(b"\\n", b"\n")
        .replace(b"\\r", b"\r")
        .replace(b"\\t", b"\t")
        .replace(b"\\(", b"(")
        .replace(b"\\)", b")")
        .replace(b"\\\\", b"\\")
    )
    return inner.decode("latin-1", errors="ignore")


def _extract_docx_text(raw: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive (missing word/document.xml)")
        info = zf.getinfo("word/document.xml")
        if info.file_size > _MAX_DOCX_XML_BYTES:
            raise ValueError("Uncompressed .docx content exceeds 10 MB safety limit")
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    paragraphs: list[str] = []
    for p in root.iter():
        if p.tag.endswith("}p"):
            parts = [t.text for t in p.iter() if t.tag.endswith("}t") and t.text]
            if parts:
                paragraphs.append("".join(parts))
    return "\n".join(paragraphs).strip()


def _extract_pdf_text(raw: bytes) -> str:
    if not raw.startswith(b"%PDF"):
        raise ValueError("File does not appear to be a valid PDF")
    # Use pypdf if installed in the environment
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(io.BytesIO(raw))
        pages = [(page.extract_text() or "") for page in reader.pages]
        joined = "\n\n".join(p.strip() for p in pages if p.strip()).strip()
        if joined:
            return joined
    except ImportError:
        pass
    except Exception:
        pass

    # Safe stdlib fallback for uncompressed or FlateDecode text streams
    chunks: list[str] = []
    for match in _PDF_STREAM_RE.finditer(raw):
        stream_data = match.group(1)
        candidates = [stream_data]
        try:
            candidates.insert(0, zlib.decompress(stream_data))
        except Exception:
            pass
        for data in candidates:
            if b"BT" not in data or b"ET" not in data:
                continue
            for m in _PDF_LITERAL_RE.finditer(data):
                full = m.group(0)
                arr = m.group(1)
                if arr is not None:
                    line = "".join(_decode_pdf_literal(s.group(0)) for s in _PDF_INNER_STR_RE.finditer(arr))
                    if line.strip():
                        chunks.append(line)
                else:
                    lit = full.rsplit(b")", 1)[0] + b")"
                    decoded = _decode_pdf_literal(lit)
                    if decoded.strip():
                        chunks.append(decoded)
            if sum(len(c) for c in chunks) > _MAX_EXTRACTED_CHARS:
                break
    return "\n".join(chunks).strip()


def extract_upload_payload(
    filename: str,
    content_base64: str,
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Validate and safely extract text from an uploaded TXT/MD/PDF/DOCX payload."""
    raw_name = filename.replace("\\", "/")
    safe_name = Path(raw_name).name.strip()
    if not safe_name or safe_name in {".", ".."}:
        return None, JSONResponse(status_code=400, content={"error": "Invalid filename"})

    ext = Path(safe_name).suffix.lower()
    if ext == ".doc":
        return None, JSONResponse(
            status_code=415,
            content={
                "error": "Legacy binary .doc files are not supported. Please save as .docx, .pdf, or .txt."
            },
        )
    if ext not in _SUPPORTED_UPLOAD_EXTENSIONS:
        return None, JSONResponse(
            status_code=415,
            content={
                "error": f"Unsupported file type '{ext or 'none'}'. Allowed: PDF, DOCX, images (PNG, JPG, WEBP, BMP), LaTeX (.tex), TXT, MD, CSV, JSON, YAML, XML, HTML, RTF, code files."
            },
        )

    try:
        raw_bytes = base64.b64decode(content_base64, validate=True)
    except Exception:
        return None, JSONResponse(status_code=400, content={"error": "Invalid base64 file payload"})

    if len(raw_bytes) == 0:
        return None, JSONResponse(status_code=422, content={"error": "Uploaded file is empty"})
    if len(raw_bytes) > _MAX_UPLOAD_BYTES:
        return None, JSONResponse(status_code=413, content={"error": "File exceeds 5 MB safety limit"})

    ocr_pages = 0
    ocr_lines = 0
    pages_total = 0

    try:
        if ext in _TEXT_EXTENSIONS:
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                text = raw_bytes.decode("latin-1", errors="ignore")
            text = text.replace("\x00", "").strip()
        elif ext in IMAGE_EXTENSIONS:
            text, ocr_lines = extract_image_ocr(raw_bytes)
            ocr_pages = 1 if text else 0
            pages_total = 1
        elif ext == ".docx":
            text = _extract_docx_text(raw_bytes)
        else:  # .pdf
            text, pdf_meta = extract_pdf_with_ocr(raw_bytes)
            pages_total = int(pdf_meta.get("pages_total") or 0)
            ocr_pages = int(pdf_meta.get("ocr_pages") or 0)
            ocr_lines = int(pdf_meta.get("ocr_lines") or 0)
            if not text:
                text = _extract_pdf_text(raw_bytes)
    except Exception as exc:
        return None, JSONResponse(
            status_code=422,
            content={"error": f"Could not extract text from '{safe_name}': {type(exc).__name__}: {str(exc)[:140]}"},
        )

    if not text:
        return None, JSONResponse(
            status_code=422,
            content={
                "error": (
                    f"No extractable text found in '{safe_name}'. "
                    "If it is a scanned/image-only or encrypted PDF or image without readable text, try a clearer file or paste the text directly."
                )
            },
        )

    truncated = len(text) > _MAX_EXTRACTED_CHARS
    if truncated:
        text = text[:_MAX_EXTRACTED_CHARS]

    return (
        {
            "filename": safe_name,
            "extension": ext,
            "chars": len(text),
            "truncated": truncated,
            "ocr_pages": ocr_pages,
            "ocr_lines": ocr_lines,
            "pages_total": pages_total,
            "text": text,
        },
        None,
    )


@router.post("/demo/upload")
def demo_upload(request: DemoUploadRequest, raw_request: Request) -> Any:
    payload, err_resp = extract_upload_payload(request.filename, request.content_base64)
    if err_resp is not None or payload is None:
        return err_resp

    scope_id = _valid_demo_scope(raw_request.cookies.get(_DEMO_SCOPE_COOKIE)) or (
        f"dupl_{secrets.token_urlsafe(24)}"
    )
    norm_uploaded = _normalize_path(str(payload["filename"]))
    if norm_uploaded:
        digest = hashlib.sha256(str(payload["text"]).encode("utf-8")).hexdigest()
        AuthDB().save_demo_upload(
            scope_id=scope_id,
            filename=norm_uploaded,
            content_sha256=digest,
        )

    response = JSONResponse(status_code=200, content=payload)
    response.set_cookie(
        key=_DEMO_SCOPE_COOKIE,
        value=scope_id,
        httponly=True,
        samesite="lax",
        max_age=3600,
    )
    return response


@router.get("/demo/summary")
def demo_summary() -> dict[str, str | None]:
    if not _RESULTS_DIR.exists():
        return {"text": None}
    candidates = [
        p
        for p in _RESULTS_DIR.glob("latest*.md")
        if p.is_file()
    ]
    if not candidates:
        return {"text": None}
    newest = max(candidates, key=lambda p: p.stat().st_mtime)
    return {"text": newest.read_text(encoding="utf-8")}


@router.get("/demo")
def demo_page() -> Any:
    if _DEMO_HTML_PATH.exists():
        return FileResponse(_DEMO_HTML_PATH, media_type="text/html")
    return HTMLResponse(
        content=(
            "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
            "<title>WardenAI Demo</title></head>"
            "<body><h1>WardenAI 3-Pane Demo</h1>"
            "<p>Demo UI placeholder (viewer/demo.html not created yet).</p></body></html>"
        )
    )
