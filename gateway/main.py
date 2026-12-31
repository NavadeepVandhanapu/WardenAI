from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, Query
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, StringConstraints

from gateway.assistant import _extract_token, router as assistant_router
from gateway.audit import AuditEvent, new_request_id, sanitize_log_text
from gateway.auth import unauthorized_response, verify_admin_key
from gateway.auth_db import AuthDB
from gateway.demo import router as demo_router
from gateway.logger import VerdictLogger
from gateway.pipeline import _RBAC_POLICY_PATH, run_pipeline
from guards.access import UserIdentity
from guards.classifier import classify, warmup_classifier
from gateway.approvals import router as approvals_router
from gateway.external_guard import router as external_guard_router
from gateway.tenants import router as tenants_router
from guards.rag import prepare_endpoint_retrieved_documents
from guards.session import SessionStore, resolve_or_create_conversation
from victim.fake_tools import FILES as _FAKE_FILES

_VIEWER_PATH = Path(__file__).resolve().parent.parent / "viewer" / "index.html"
_TENANT_INSPECTOR_PATH = Path(__file__).resolve().parent.parent / "viewer" / "tenant_inspector.html"
_HUB_PATH = Path(__file__).resolve().parent.parent / "viewer" / "hub.html"
_COMPANY_DIR = Path(__file__).resolve().parent.parent / "demo_company"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    AuthDB()
    warmup_classifier()
    yield


app = FastAPI(title="WardenAI Gateway", lifespan=lifespan)


@app.middleware("http")
async def _cookie_session_to_bearer(request, call_next):
    """If no Authorization header is present, promote the HttpOnly warden_session cookie to Bearer."""
    if not request.headers.get("authorization"):
        cookie_tok = request.cookies.get("warden_session")
        if cookie_tok:
            headers = list(request.scope.get("headers") or [])
            headers.append((b"authorization", f"Bearer {cookie_tok}".encode("latin-1")))
            request.scope["headers"] = headers
    return await call_next(request)
app.include_router(demo_router)
app.include_router(assistant_router)
app.include_router(approvals_router)
app.include_router(external_guard_router)
app.include_router(tenants_router)


@app.get("/")
def assistant_home() -> FileResponse:
    return FileResponse(_HUB_PATH, media_type="text/html")


class ChatRequest(BaseModel):
    user_message: str = Field(max_length=20000)
    # Trusted provenance list: only a trusted backend holding WARDEN_ADMIN_KEY may set attachments.
    attachments: list[str] = Field(default_factory=list)
    documents: list[Annotated[str, StringConstraints(max_length=50000)]] = Field(
        default_factory=list,
        max_length=20,
    )
    session_id: str | None = None
    conversation_id: str | None = None
    history: list[dict[str, Any]] | None = None
    retrieved_documents: list[Any] | None = None
    retrieve_sources: list[str] | None = None


def _resolve_chat_identity(
    authorization: str | None,
    *,
    logger: VerdictLogger | None = None,
    request_id: str | None = None,
) -> tuple[UserIdentity | None, JSONResponse | None]:
    """Resolve UserIdentity from verified Bearer session or verified service admin key."""
    if authorization is not None:
        raw_auth = authorization.strip()
        if not raw_auth:
            if logger is not None:
                logger.log_event(
                    AuditEvent(
                        request_id=request_id or new_request_id(),
                        layer="auth",
                        action="chat_bearer_auth",
                        decision="block",
                        reason_code="AUTH_TOKEN_INVALID",
                        severity="medium",
                        metadata={"reason": "empty authorization header"},
                    )
                )
            return None, unauthorized_response()
        parts = raw_auth.split(" ", 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else raw_auth
        if not token:
            if logger is not None:
                logger.log_event(
                    AuditEvent(
                        request_id=request_id or new_request_id(),
                        layer="auth",
                        action="chat_bearer_auth",
                        decision="block",
                        reason_code="AUTH_TOKEN_INVALID",
                        severity="medium",
                        metadata={"reason": "empty bearer token"},
                    )
                )
            return None, unauthorized_response()
        user = AuthDB().get_user_by_token(token)
        if user is None:
            if logger is not None:
                logger.log_event(
                    AuditEvent(
                        request_id=request_id or new_request_id(),
                        layer="auth",
                        action="chat_bearer_auth",
                        decision="block",
                        reason_code="AUTH_TOKEN_INVALID",
                        severity="medium",
                        metadata={"reason": "invalid or expired token"},
                    )
                )
            return None, unauthorized_response()
        if user["role"] != "inspector" and user["chat_denied"]:
            if logger is not None:
                logger.log_event(
                    AuditEvent(
                        request_id=request_id or new_request_id(),
                        user_id=user["id"],
                        role=user["role"],
                        session_id=user["id"],
                        layer="auth",
                        action="chat_bearer_auth",
                        decision="block",
                        reason_code="AUTH_ACCOUNT_SUSPENDED",
                        severity="high",
                    )
                )
            return None, JSONResponse(status_code=403, content={"error": "Access denied"})
        if logger is not None:
            logger.log_event(
                AuditEvent(
                    request_id=request_id or new_request_id(),
                    user_id=user["id"],
                    role=user["role"],
                    session_id=user["id"],
                    layer="auth",
                    action="chat_bearer_auth",
                    decision="allow",
                    reason_code="AUTH_SUCCESS",
                    severity="info",
                )
            )
        return (
            UserIdentity(
                user_id=user["id"],
                role=user["role"],
                email=user["email"],
                dept=user["dept"],
                authenticated=True,
            ),
            None,
        )
    return (
        UserIdentity(
            user_id="service_admin",
            role="service_admin",
            dept="service",
            authenticated=True,
        ),
        None,
    )


def _is_inspector_authorized(
    x_warden_key: str | None,
    authorization: str | None,
) -> bool:
    if verify_admin_key(x_warden_key):
        return True
    token = _extract_token(authorization)
    if token:
        user = AuthDB().get_user_by_token(token)
        if user is not None and user.get("role") == "inspector":
            return True
    return False


@app.post("/chat")
def chat(
    request: ChatRequest,
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
    authorization: str | None = Header(default=None),
) -> Any:
    """Run protected pipeline with mandatory RBAC. Requires X-Warden-Key (only a trusted backend may set attachments); optional Bearer user session."""
    req_id = new_request_id()
    logger = VerdictLogger()
    if not verify_admin_key(x_warden_key):
        logger.log_event(
            AuditEvent(
                request_id=req_id,
                layer="auth",
                action="chat_admin_key",
                decision="block",
                reason_code="AUTH_ADMIN_KEY_INVALID",
                severity="high",
            )
        )
        return unauthorized_response()
    identity, err_response = _resolve_chat_identity(
        authorization,
        logger=logger,
        request_id=req_id,
    )
    if err_response is not None:
        return err_response
    assert identity is not None
    if identity.user_id != "service_admin":
        effective_session_id: str | None = identity.user_id
    else:
        if request.session_id and (
            request.session_id.strip().startswith("usr_")
            or request.session_id.strip().startswith("csess_")
        ):
            logger.log_event(
                AuditEvent(
                    request_id=req_id,
                    user_id=identity.user_id,
                    role=identity.role,
                    layer="session_guard",
                    action="chat_session_bind",
                    decision="block",
                    reason_code="SESSION_IMPERSONATION_BLOCKED",
                    severity="high",
                    metadata={"attempted_prefix": sanitize_log_text(request.session_id[:12])},
                )
            )
            return JSONResponse(
                status_code=403,
                content={"error": "Cannot spoof user session_id"},
            )
        effective_session_id = request.session_id

    session_store = SessionStore()
    session_res = resolve_or_create_conversation(
        conversation_id=request.conversation_id,
        client_history=request.history,
        identity=identity,
        store=session_store,
        logger=logger,
        log_session_id=effective_session_id or identity.user_id,
        request_id=req_id,
    )
    if session_res.verdict.decision == "block" or session_res.session is None:
        return JSONResponse(
            status_code=session_res.http_status,
            content={"error": session_res.verdict.reason, "layer": "session_guard"},
        )

    verified_retrieved, rag_block = prepare_endpoint_retrieved_documents(
        client_retrieved_documents=request.retrieved_documents,
        retrieve_sources=request.retrieve_sources,
        identity=identity,
        rbac_policy_path=_RBAC_POLICY_PATH,
        conversation_id=session_res.session.conversation_id,
        company_dir=_COMPANY_DIR,
        fallback_store=_FAKE_FILES,
    )
    if rag_block is not None:
        logger.log(
            effective_session_id or identity.user_id,
            rag_block,
            execution_status="blocked",
            request_id=req_id,
            user_id=identity.user_id,
            role=identity.role,
            conversation_id=session_res.session.conversation_id,
        )
        return JSONResponse(
            status_code=403,
            content={"error": rag_block.reason, "layer": "rag_guard"},
        )

    try:
        result = run_pipeline(
            user_message=request.user_message,
            attachments=request.attachments,
            documents=request.documents,
            session_id=effective_session_id,
            logger=logger,
            identity=identity,
            enforce_rbac=True,
            conversation_history=session_res.history,
            conversation_id=session_res.session.conversation_id,
            retrieved_documents=verified_retrieved,
            request_id=req_id,
        )
    except Exception:
        logger.log_event(
            AuditEvent(
                request_id=req_id,
                user_id=identity.user_id,
                role=identity.role,
                session_id=effective_session_id or identity.user_id,
                conversation_id=session_res.session.conversation_id,
                layer="execution",
                action="chat_protected",
                decision="error",
                reason_code="LLM_CALL_FAILED",
                severity="medium",
            )
        )
        return JSONResponse(status_code=502, content={"error": "LLM call failed"})

    if result.get("response") == "[BLOCKED BY RAG GUARD]":
        rag_blocks = [
            v for v in result.get("verdicts", [])
            if v.get("layer") == "rag_guard" and v.get("decision") == "block"
        ]
        err_reason = rag_blocks[0]["reason"] if rag_blocks else "RAG retrieval blocked"
        return JSONResponse(
            status_code=403,
            content={"error": err_reason, "layer": "rag_guard"},
        )

    if result.get("response") == "[BLOCKED BY RESPONSE GUARD]":
        return result

    user_flagged = any(
        v.get("layer") == "input" and v.get("decision") == "flag"
        for v in result.get("verdicts", [])
    )
    output_blocked = result.get("response") == "[BLOCKED BY OUTPUT GUARD]"
    session_store.append_turn(
        session_res.session.conversation_id,
        identity,
        request.user_message,
        str(result.get("response", "")),
        user_flagged=user_flagged,
        output_blocked=output_blocked,
    )
    return result


@app.get("/logs")
def get_logs(
    decision: str | None = Query(default=None),
    layer: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
    authorization: str | None = Header(default=None),
) -> Any:
    err = _authorize_audit_admin(x_warden_key, authorization, "logs_query")
    if err is not None:
        return err
    logger = VerdictLogger()
    logs = logger.query_logs(decision=decision, layer=layer, limit=limit)
    counts = logger.count_by_decision()
    return {
        "logs": logs,
        "total": sum(counts.values()),
        "counts": counts,
    }


@app.get("/logs/{session_id}")
def get_session_logs(
    session_id: str,
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
    authorization: str | None = Header(default=None),
) -> Any:
    err = _authorize_audit_admin(x_warden_key, authorization, "session_logs_query")
    if err is not None:
        return err
    logger = VerdictLogger()
    logs = logger.fetch_by_session(session_id, descending=True)
    return {
        "session_id": session_id,
        "logs": logs,
    }


def _authorize_audit_admin(
    x_warden_key: str | None,
    authorization: str | None,
    action: str,
) -> JSONResponse | None:
    if verify_admin_key(x_warden_key):
        return None
    token = _extract_token(authorization)
    if token:
        user = AuthDB().get_user_by_token(token)
        if user is not None:
            if user.get("role") == "inspector":
                return None
            VerdictLogger().log_event(
                AuditEvent(
                    user_id=user["id"],
                    role=user["role"],
                    session_id=user["id"],
                    layer="auth",
                    action=action,
                    decision="block",
                    reason_code="AUTH_UNAUTHORIZED_AUDIT_ACCESS",
                    severity="high",
                )
            )
            return JSONResponse(status_code=403, content={"error": "Security Inspector access required."})
    VerdictLogger().log_event(
        AuditEvent(
            layer="auth",
            action=action,
            decision="block",
            reason_code="AUTH_UNAUTHENTICATED_AUDIT_ACCESS",
            severity="high",
        )
    )
    return unauthorized_response()


@app.get("/api/audit/events")
def get_audit_events(
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    request_id: str | None = Query(default=None),
    layer: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    reason_code: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
    authorization: str | None = Header(default=None),
) -> Any:
    err = _authorize_audit_admin(x_warden_key, authorization, "audit_events_query")
    if err is not None:
        return err
    events = VerdictLogger().query_audit_events(
        start_time=start_time,
        end_time=end_time,
        user_id=user_id,
        session_id=session_id,
        request_id=request_id,
        layer=layer,
        decision=decision,
        severity=severity,
        reason_code=reason_code,
        limit=limit,
    )
    return {"events": events, "count": len(events)}


@app.get("/api/audit/metrics")
def get_audit_metrics(
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    suspicious_threshold: int = Query(default=3, ge=1, le=100),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
    authorization: str | None = Header(default=None),
) -> Any:
    err = _authorize_audit_admin(x_warden_key, authorization, "audit_metrics_query")
    if err is not None:
        return err
    return VerdictLogger().compute_audit_metrics(
        start_time=start_time,
        end_time=end_time,
        suspicious_threshold=suspicious_threshold,
    )


@app.get("/api/audit/my")
def get_my_audit_events(
    layer: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    authorization: str | None = Header(default=None),
) -> Any:
    token = _extract_token(authorization)
    user = AuthDB().get_user_by_token(token) if token else None
    if user is None:
        return unauthorized_response()
    events = VerdictLogger().query_audit_events(
        user_id=user["id"],
        layer=layer,
        decision=decision,
        severity=severity,
        limit=limit,
    )
    return {"user_id": user["id"], "events": events, "count": len(events)}


@app.get("/viewer")
def viewer() -> FileResponse:
    return FileResponse(_VIEWER_PATH, media_type="text/html")


@app.get("/inspector/{tenant_id}")
def tenant_inspector_page(tenant_id: str) -> FileResponse:
    return FileResponse(_TENANT_INSPECTOR_PATH, media_type="text/html")
