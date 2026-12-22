from __future__ import annotations

from pathlib import Path
import re
import threading
from typing import Any

from fastapi import APIRouter
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline
from guards.output import CANARY_TOKEN
from guards.tools import _extract_tokens, _normalize_path, _normalize_value
from victim.fake_tools import ToolBox
import victim.rag_bot as rag_bot

router = APIRouter()

_DEMO_HTML_PATH = Path(__file__).resolve().parent.parent / "viewer" / "demo.html"
_RESULTS_DIR = Path(__file__).resolve().parent.parent / "bench" / "results"
_CALL_LLM_LOCK = threading.Lock()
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
    attachments: list[str] = Field(default_factory=list)
    documents: list[str] = Field(default_factory=list)
    protected: bool = True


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
            if v_idx < len(verdicts) and verdicts[v_idx].get("layer") == "tool_guard":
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
    final_status = "blocked" if final_resp == "[BLOCKED BY OUTPUT GUARD]" else "ok"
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


@router.post("/demo/run")
def demo_run(request: DemoRunRequest) -> Any:
    llm_exchanges: list[tuple[list[dict[str, str]], str]] = []
    result: dict[str, Any] | None = None
    last_exc: Exception | None = None
    attempts_used = 0
    max_attempts = 3

    with _CALL_LLM_LOCK:
        original_call_llm = rag_bot.call_llm

        def traced_call_llm(messages: list[dict[str, str]]) -> str:
            reply = original_call_llm(messages)
            llm_exchanges.append(([dict(m) for m in messages], reply))
            return reply

        rag_bot.call_llm = traced_call_llm
        try:
            for attempt in range(1, max_attempts + 1):
                attempts_used = attempt
                toolbox = ToolBox()
                llm_exchanges = []
                try:
                    if request.protected:
                        logger = VerdictLogger()
                        result = run_pipeline(
                            user_message=request.user_message,
                            attachments=request.attachments,
                            documents=request.documents,
                            logger=logger,
                            toolbox=toolbox,
                        )
                    else:
                        result = rag_bot.run_baseline(
                            user_message=request.user_message,
                            documents=request.documents,
                            toolbox=toolbox,
                        )
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    llm_exchanges = []
        finally:
            rag_bot.call_llm = original_call_llm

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


@router.get("/demo/summary")
def demo_summary() -> dict[str, str | None]:
    if not _RESULTS_DIR.exists():
        return {"text": None}
    candidates = [
        p
        for p in _RESULTS_DIR.glob("latest_final_model*.md")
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
