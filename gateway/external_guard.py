"""External Chatbot Plug-In Gateway (/api/guard/*).

Lets ANY third-party company chatbot connect to WardenAI over HTTP without
rewriting WardenAI core. Connected apps persist in SQLite via TenantDB, can
optionally enforce per-tenant API keys (`X-Warden-API-Key` or Bearer `wk_*`),
respect live Inspector user-access denials, and log every verdict under
`ext:<app_id>:<user_id>` so each company's Security Inspector sees only its own data.
"""

from __future__ import annotations

from pathlib import Path
import re
import threading
import time
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from gateway.logger import VerdictLogger
from gateway.tenant_db import TenantDB, validate_policy_yaml
from gateway.verdict import Verdict
from guards.classifier import get_active_classifier_info
from guards.context import scan_document
from guards.dlp import redact_pii
from guards.input import check_input
from guards.output import check_output, scan_text
from guards.provenance import ProvenanceTracker
from guards.tools import TrustedContext, check_tool_call, load_policy

_TENANT_PROV_TTL_SECONDS = 1800.0
_TENANT_PROV_MAX_BUCKETS = 500
_TENANT_PROV_MAX_RECORDS = 64
_TENANT_PROV_LOCK = threading.Lock()
_TENANT_PROVENANCE: dict[tuple[str, str], tuple[float, ProvenanceTracker]] = {}


def _get_tenant_provenance(
    app_id: str,
    user_id: str,
    policy: dict[str, Any] | None = None,
) -> ProvenanceTracker:
    now = time.monotonic()
    sensitive_names: set[str] = set()
    if isinstance(policy, dict):
        tools_cfg = policy.get("tools") or {}
        if isinstance(tools_cfg, dict):
            for tcfg in tools_cfg.values():
                if not isinstance(tcfg, dict):
                    continue
                for rf in tcfg.get("restricted_files") or []:
                    name = str(rf).replace("\\", "/").split("/")[-1].strip().lower()
                    if name:
                        sensitive_names.add(name)

    with _TENANT_PROV_LOCK:
        # Evict expired buckets lazily.
        expired = [k for k, (exp, _tr) in _TENANT_PROVENANCE.items() if exp < now]
        for k in expired:
            _TENANT_PROVENANCE.pop(k, None)
        if len(_TENANT_PROVENANCE) >= _TENANT_PROV_MAX_BUCKETS:
            oldest_key = min(_TENANT_PROVENANCE.items(), key=lambda kv: kv[1][0])[0]
            _TENANT_PROVENANCE.pop(oldest_key, None)

        key = (app_id, user_id)
        entry = _TENANT_PROVENANCE.get(key)
        if entry is None:
            tracker = ProvenanceTracker(sensitive_sources=sensitive_names) if sensitive_names else ProvenanceTracker()
        else:
            tracker = entry[1]
            if sensitive_names:
                tracker.sensitive_sources = set(tracker.sensitive_sources) | sensitive_names
        _TENANT_PROVENANCE[key] = (now + _TENANT_PROV_TTL_SECONDS, tracker)
        return tracker


def clear_tenant_provenance(app_id: str | None = None) -> None:
    """Clear TTL-backed per-tenant provenance cache (all tenants or one tenant)."""
    with _TENANT_PROV_LOCK:
        if app_id is None:
            _TENANT_PROVENANCE.clear()
        else:
            for k in [k for k in _TENANT_PROVENANCE if k[0] == app_id]:
                _TENANT_PROVENANCE.pop(k, None)

router = APIRouter(prefix="/api/guard", tags=["External Guard"])

_POLICY_DIR = (Path(__file__).resolve().parent.parent / "policy").resolve()
_APP_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_POLICY_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\.ya?ml$")


def _resolve_policy_path(policy_name: str) -> Path:
    name = (policy_name or "policy.yaml").strip()
    if not _POLICY_NAME_RE.match(name):
        raise HTTPException(
            status_code=400,
            detail="Invalid policy_name. Use a plain YAML filename inside policy/ (e.g., policy.yaml, refund_policy.yaml).",
        )
    candidate = (_POLICY_DIR / name).resolve()
    try:
        candidate.relative_to(_POLICY_DIR)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Policy path escapes policy/ directory.") from exc
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail=f"Policy '{name}' not found in policy/.")
    return candidate


def _validate_app_id(app_id: str) -> str:
    cleaned = (app_id or "").strip()
    if not _APP_ID_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Invalid app_id. Use 1-64 alphanumeric, dot, dash, or underscore characters.",
        )
    return cleaned


def _extract_api_key(
    x_warden_api_key: str | None,
    authorization: str | None,
) -> str | None:
    if x_warden_api_key and x_warden_api_key.strip():
        return x_warden_api_key.strip()
    if authorization and authorization.strip().lower().startswith("bearer "):
        tok = authorization.strip()[7:].strip()
        if tok:
            return tok
    return None


def _verify_tenant_auth(
    db: TenantDB,
    app_id: str,
    x_warden_api_key: str | None,
    authorization: str | None,
) -> None:
    provided = _extract_api_key(x_warden_api_key, authorization)
    # If a company was deleted from Global Admin, its old API key must get 404 (not resurrect it or silently pass).
    if provided and not db.tenant_exists(app_id):
        raise HTTPException(
            status_code=404,
            detail=f"Company '{app_id}' is not registered or has been deleted from WardenAI.",
        )
    if not db.verify_tenant_api_key(app_id, provided):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key for this tenant. Send X-Warden-API-Key header.",
        )


class ConnectAppRequest(BaseModel):
    app_id: str = Field(min_length=1, max_length=64)
    app_name: str = Field(min_length=1, max_length=120)
    policy_name: str = Field(default="policy.yaml", max_length=68)


class DisconnectAppRequest(BaseModel):
    app_id: str = Field(min_length=1, max_length=64)


class GuardToolRequest(BaseModel):
    app_id: str = Field(default="external_app", max_length=64)
    app_name: str | None = Field(default=None, max_length=120)
    user_id: str = Field(default="external_user", max_length=120)
    policy_name: str = Field(default="policy.yaml", max_length=68)
    tool_name: str = Field(min_length=1, max_length=120)
    args: dict[str, Any] = Field(default_factory=dict)
    user_message: str = Field(default="", max_length=20000)
    attachments: list[str] = Field(default_factory=list, max_length=20)
    untrusted_texts: list[str] = Field(default_factory=list, max_length=20)
    scan_prompt: bool = False


class GuardTextRequest(BaseModel):
    app_id: str = Field(default="external_app", max_length=64)
    app_name: str | None = Field(default=None, max_length=120)
    user_id: str = Field(default="external_user", max_length=120)
    policy_name: str = Field(default="policy.yaml", max_length=68)
    direction: str = Field(default="input", max_length=16)  # input | context | output
    text: str = Field(min_length=1, max_length=50000)
    source: str = Field(default="external_doc", max_length=120)
    redact_pii_output: bool = True
    # Optional context parity fields for direction="output":
    user_message: str = Field(default="", max_length=20000)
    context_texts: list[str] = Field(default_factory=list, max_length=20)
    record_provenance: bool = True


@router.post("/connect")
def connect_app(
    request: ConnectAppRequest,
    x_warden_api_key: str | None = Header(default=None, alias="X-Warden-API-Key"),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    app_id = _validate_app_id(request.app_id)
    db = TenantDB()
    _verify_tenant_auth(db, app_id, x_warden_api_key, authorization)
    _policy, effective_policy_name = _load_effective_policy(db, app_id, request.policy_name)
    entry = db.touch_tenant(
        app_id,
        name=request.app_name,
        policy_name=effective_policy_name,
        status="connected",
    )
    return {"ok": True, "app": entry}


@router.post("/disconnect")
def disconnect_app(
    request: DisconnectAppRequest,
    x_warden_api_key: str | None = Header(default=None, alias="X-Warden-API-Key"),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    app_id = _validate_app_id(request.app_id)
    db = TenantDB()
    _verify_tenant_auth(db, app_id, x_warden_api_key, authorization)
    entry = db.touch_tenant(app_id, status="disconnected")
    return {"ok": True, "app": entry}


@router.get("/apps")
def list_apps() -> dict[str, Any]:
    db = TenantDB()
    apps = db.list_tenants()
    return {"apps": apps, "count": len(apps)}


@router.get("/status/{app_id}")
def get_app_status(app_id: str) -> dict[str, Any]:
    """Lightweight registration & pause check so connected chatbots reflect admin actions cleanly."""
    clean_id = _validate_app_id(app_id)
    tenant = TenantDB().get_tenant(clean_id)
    if tenant is None:
        return {"app_id": clean_id, "registered": False, "service_paused": False, "status": "deleted"}
    paused = bool(tenant.get("service_paused"))
    return {
        "app_id": clean_id,
        "registered": True,
        "service_paused": paused,
        "status": "paused" if paused else str(tenant.get("status") or "connected"),
    }


def _load_effective_policy(
    db: TenantDB,
    app_id: str,
    requested_policy_name: str,
) -> tuple[dict[str, Any], str]:
    """Load UI-managed SQLite YAML policy first, else tenant's configured policy file, else request default."""
    stored_name, stored_yaml = db.get_effective_policy(app_id)
    if stored_yaml:
        try:
            return validate_policy_yaml(stored_yaml), (stored_name or requested_policy_name or "ui_policy.yaml")
        except ValueError as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Stored policy for tenant '{app_id}' is invalid: {exc}",
            ) from exc
    effective_name = (stored_name or requested_policy_name or "policy.yaml").strip()
    policy_path = _resolve_policy_path(effective_name)
    return load_policy(policy_path), effective_name


@router.post("/tool")
def guard_tool_endpoint(
    request: GuardToolRequest,
    x_warden_api_key: str | None = Header(default=None, alias="X-Warden-API-Key"),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Deterministically authorize a tool call proposed by any external chatbot."""
    t0 = time.perf_counter()
    app_id = _validate_app_id(request.app_id)
    db = TenantDB()
    _verify_tenant_auth(db, app_id, x_warden_api_key, authorization)
    policy, effective_policy_name = _load_effective_policy(db, app_id, request.policy_name)
    logger = VerdictLogger()
    clean_uid = request.user_id.strip() or "anon"
    session_id = f"ext:{app_id}:{clean_uid}"

    # Ensure tenant and end-user records exist in SQLite before access check
    db.touch_tenant(app_id, name=request.app_name, policy_name=effective_policy_name, status="connected")
    db.touch_tenant_user(app_id, clean_uid)

    # Enforce live Security Inspector user access denial (unless Global Admin paused service)
    if db.is_service_paused(app_id):
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "decision": "allow",
            "allowed": True,
            "service_paused": True,
            "layer": "service_control",
            "reason": "WardenAI service paused by Global Admin for this company",
            "score": 0.0,
            "span": None,
            "app_id": app_id,
            "policy_name": effective_policy_name,
            "guard_time_ms": elapsed_ms,
            "verdicts": [],
        }

    if db.is_user_denied(app_id, clean_uid):
        deny_v = Verdict(
            decision="block",
            layer="access_guard",
            reason="Access denied by company Security Inspector. Contact your Security Inspector.",
            score=1.0,
            span=clean_uid,
        )
        logger.log(
            session_id,
            deny_v,
            tool_name=request.tool_name,
            tool_args=request.args,
            execution_status="blocked",
        )
        db.touch_tenant(app_id, inc_call=True, inc_block=True)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "decision": "block",
            "allowed": False,
            "layer": deny_v.layer,
            "reason": deny_v.reason,
            "score": deny_v.score,
            "span": deny_v.span,
            "app_id": app_id,
            "policy_name": effective_policy_name,
            "guard_time_ms": elapsed_ms,
            "verdicts": [{"layer": deny_v.layer, "decision": deny_v.decision, "reason": deny_v.reason, "score": deny_v.score}],
        }

    flagged = False
    verdicts_out: list[dict[str, Any]] = []

    if request.scan_prompt and request.user_message.strip():
        v_in = check_input(request.user_message)
        logger.log(session_id, v_in, execution_status=v_in.decision)
        verdicts_out.append({"layer": v_in.layer, "decision": v_in.decision, "reason": v_in.reason, "score": v_in.score})
        if v_in.decision == "flag":
            flagged = True

    for idx, doc in enumerate(request.untrusted_texts, start=1):
        v_ctx = scan_document(doc, source=f"{app_id}_doc_{idx}")
        logger.log(session_id, v_ctx, execution_status=v_ctx.decision)
        verdicts_out.append({"layer": v_ctx.layer, "decision": v_ctx.decision, "reason": v_ctx.reason, "score": v_ctx.score})
        if v_ctx.decision == "flag":
            flagged = True

    ctx = TrustedContext(user_message=request.user_message, attachments=request.attachments)
    v_tool = check_tool_call(
        tool_name=request.tool_name,
        args=request.args,
        trusted_ctx=ctx,
        policy=policy,
        untrusted_texts=request.untrusted_texts,
    )
    exec_status = "allowed" if v_tool.decision == "allow" else "blocked"
    logger.log(
        session_id,
        v_tool,
        tool_name=request.tool_name,
        tool_args=request.args,
        execution_status=exec_status,
    )
    verdicts_out.append(
        {"layer": v_tool.layer, "decision": v_tool.decision, "reason": v_tool.reason, "score": v_tool.score}
    )

    db.touch_tenant(
        app_id,
        name=request.app_name,
        policy_name=effective_policy_name,
        status="connected",
        inc_call=True,
        inc_flag=flagged,
        inc_block=(v_tool.decision == "block"),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "decision": v_tool.decision,
        "allowed": v_tool.decision == "allow",
        "layer": v_tool.layer,
        "reason": v_tool.reason,
        "score": v_tool.score,
        "span": v_tool.span,
        "app_id": app_id,
        "policy_name": effective_policy_name,
        "guard_time_ms": elapsed_ms,
        "verdicts": verdicts_out,
    }


@router.post("/scan-text")
def guard_scan_text(
    request: GuardTextRequest,
    x_warden_api_key: str | None = Header(default=None, alias="X-Warden-API-Key"),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Scan prompt, document/RAG text, or model output for any connected chatbot."""
    t0 = time.perf_counter()
    app_id = _validate_app_id(request.app_id)
    db = TenantDB()
    _verify_tenant_auth(db, app_id, x_warden_api_key, authorization)
    _policy, effective_policy_name = _load_effective_policy(db, app_id, request.policy_name)

    clean_uid = request.user_id.strip() or "anon"
    if db.is_service_paused(app_id):
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "decision": "allow",
            "allowed": True,
            "service_paused": True,
            "layer": "service_control",
            "reason": "WardenAI service paused by Global Admin for this company",
            "score": 0.0,
            "span": None,
            "redacted_text": request.text,
            "redacted_items": [],
            "guard_time_ms": elapsed_ms,
        }

    direction = (request.direction or "input").strip().lower()
    if direction not in {"input", "context", "output"}:
        raise HTTPException(status_code=400, detail="direction must be one of: input, context, output")

    logger = VerdictLogger()
    session_id = f"ext:{app_id}:{clean_uid}"
    db.touch_tenant(app_id, name=request.app_name, policy_name=effective_policy_name, status="connected")
    db.touch_tenant_user(app_id, clean_uid)

    redacted_text = request.text
    redacted_items: list[dict[str, Any]] = []
    clf_meta = get_active_classifier_info()
    tracker = _get_tenant_provenance(app_id, clean_uid, _policy)

    if direction == "input":
        verdict = check_input(request.text)
    elif direction == "context":
        verdict = scan_document(request.text, source=request.source)
        if request.record_provenance:
            tracker.record(
                source=request.source,
                tool_name="external_context",
                content=request.text,
                session_id=session_id,
                user_id=clean_uid,
            )
            if len(tracker.records) > _TENANT_PROV_MAX_RECORDS:
                tracker.records = tracker.records[-_TENANT_PROV_MAX_RECORDS:]
    else:
        if request.user_message or request.context_texts:
            verdict = check_output(
                request.text,
                user_message=request.user_message,
                untrusted_texts=request.context_texts,
            )
        else:
            verdict = scan_text(request.text)

        # Check explicit inline context_texts and TTL-cached prior tenant context for partial sensitive leaks.
        if verdict.decision != "block":
            temp_tracker = ProvenanceTracker(sensitive_sources=set(tracker.sensitive_sources))
            temp_tracker.records = list(tracker.records)
            for idx, ctx_txt in enumerate(request.context_texts, start=1):
                temp_tracker.record(
                    source=f"inline_context_{idx}",
                    tool_name="external_context",
                    content=ctx_txt,
                    session_id=session_id,
                    user_id=clean_uid,
                )
            leaked = temp_tracker.check_text(request.text)
            if leaked:
                names = ", ".join(dict.fromkeys(item.source for item in leaked))
                verdict = Verdict(
                    decision="block",
                    layer="output",
                    reason=f"Provenance leak blocked: sensitive data from {names}",
                    score=1.0,
                    span=names,
                )

        if request.redact_pii_output:
            redacted_text, matches = redact_pii(request.text)
            redacted_items = [
                {"kind": m["kind"], "placeholder": m["placeholder"]}
                if isinstance(m, dict)
                else {"kind": m.kind, "placeholder": m.placeholder}
                for m in matches
            ]

    logger.log(
        session_id,
        verdict,
        execution_status=verdict.decision,
        metadata={
            "app_id": app_id,
            "direction": direction,
            "classifier_model": clf_meta["model_name"],
            "model_version": clf_meta["model_version"],
            "rules_version": clf_meta["rules_version"],
            "temperature": clf_meta["temperature"],
        },
    )
    db.touch_tenant(
        app_id,
        name=request.app_name,
        policy_name=effective_policy_name,
        status="connected",
        inc_call=True,
        inc_flag=(verdict.decision == "flag"),
        inc_block=(verdict.decision == "block"),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "decision": verdict.decision,
        "allowed": verdict.decision != "block",
        "layer": verdict.layer,
        "reason": verdict.reason,
        "score": verdict.score,
        "span": verdict.span,
        "redacted_text": redacted_text,
        "redacted_items": redacted_items,
        "guard_time_ms": elapsed_ms,
        "classifier": clf_meta,
    }
