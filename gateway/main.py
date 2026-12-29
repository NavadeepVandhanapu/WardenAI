from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, Query
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, StringConstraints

from gateway.assistant import _extract_token, router as assistant_router
from gateway.auth import unauthorized_response, verify_admin_key
from gateway.auth_db import AuthDB
from gateway.demo import router as demo_router
from gateway.logger import VerdictLogger
from gateway.pipeline import _RBAC_POLICY_PATH, run_pipeline
from guards.access import UserIdentity
from guards.classifier import classify
from gateway.approvals import router as approvals_router
from guards.rag import prepare_endpoint_retrieved_documents
from guards.session import SessionStore, resolve_or_create_conversation
from victim.fake_tools import FILES as _FAKE_FILES

_VIEWER_PATH = Path(__file__).resolve().parent.parent / "viewer" / "index.html"
_ASSISTANT_PATH = Path(__file__).resolve().parent.parent / "viewer" / "assistant.html"
_COMPANY_DIR = Path(__file__).resolve().parent.parent / "demo_company"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    AuthDB()
    classify("warmup")
    yield


app = FastAPI(title="WardenAI Gateway", lifespan=lifespan)
app.include_router(demo_router)
app.include_router(assistant_router)
app.include_router(approvals_router)


@app.get("/")
def assistant_home() -> FileResponse:
    return FileResponse(_ASSISTANT_PATH, media_type="text/html")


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


def _resolve_chat_identity(authorization: str | None) -> tuple[UserIdentity | None, JSONResponse | None]:
    """Resolve UserIdentity from verified Bearer session or verified service admin key."""
    if authorization is not None:
        raw_auth = authorization.strip()
        if not raw_auth:
            return None, unauthorized_response()
        parts = raw_auth.split(" ", 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else raw_auth
        if not token:
            return None, unauthorized_response()
        user = AuthDB().get_user_by_token(token)
        if user is None:
            return None, unauthorized_response()
        if user["role"] != "inspector" and user["chat_denied"]:
            return None, JSONResponse(status_code=403, content={"error": "Access denied"})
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
    if not verify_admin_key(x_warden_key):
        return unauthorized_response()
    identity, err_response = _resolve_chat_identity(authorization)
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
            return JSONResponse(
                status_code=403,
                content={"error": "Cannot spoof user session_id"},
            )
        effective_session_id = request.session_id

    logger = VerdictLogger()
    session_store = SessionStore()
    session_res = resolve_or_create_conversation(
        conversation_id=request.conversation_id,
        client_history=request.history,
        identity=identity,
        store=session_store,
        logger=logger,
        log_session_id=effective_session_id or identity.user_id,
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
        logger.log(effective_session_id or identity.user_id, rag_block, execution_status="blocked")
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
        )
    except Exception:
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
    if not _is_inspector_authorized(x_warden_key, authorization):
        return unauthorized_response()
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
    if not _is_inspector_authorized(x_warden_key, authorization):
        return unauthorized_response()
    logger = VerdictLogger()
    logs = logger.fetch_by_session(session_id, descending=True)
    return {
        "session_id": session_id,
        "logs": logs,
    }


@app.get("/viewer")
def viewer() -> FileResponse:
    return FileResponse(_VIEWER_PATH, media_type="text/html")
