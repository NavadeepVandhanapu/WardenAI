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
from gateway.pipeline import run_pipeline
from guards.classifier import classify

_VIEWER_PATH = Path(__file__).resolve().parent.parent / "viewer" / "index.html"
_ASSISTANT_PATH = Path(__file__).resolve().parent.parent / "viewer" / "assistant.html"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    AuthDB()
    classify("warmup")
    yield


app = FastAPI(title="WardenAI Gateway", lifespan=lifespan)
app.include_router(demo_router)
app.include_router(assistant_router)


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
    """Run protected pipeline. Requires X-Warden-Key or an Inspector session token; only a trusted backend may set attachments."""
    if not _is_inspector_authorized(x_warden_key, authorization):
        return unauthorized_response()
    logger = VerdictLogger()
    try:
        return run_pipeline(
            user_message=request.user_message,
            attachments=request.attachments,
            documents=request.documents,
            session_id=request.session_id,
            logger=logger,
        )
    except Exception:
        return JSONResponse(status_code=502, content={"error": "LLM call failed"})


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
