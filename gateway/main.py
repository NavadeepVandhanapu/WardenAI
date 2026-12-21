from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline

app = FastAPI(title="WardenAI Gateway")

_VIEWER_PATH = Path(__file__).resolve().parent.parent / "viewer" / "index.html"


class ChatRequest(BaseModel):
    user_message: str
    attachments: list[str] = Field(default_factory=list)
    documents: list[str] = Field(default_factory=list)
    session_id: str | None = None


@app.post("/chat")
def chat(request: ChatRequest) -> dict[str, Any]:
    logger = VerdictLogger()
    return run_pipeline(
        user_message=request.user_message,
        attachments=request.attachments,
        documents=request.documents,
        session_id=request.session_id,
        logger=logger,
    )


@app.get("/logs")
def get_logs(
    decision: str | None = Query(default=None),
    layer: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
) -> dict[str, Any]:
    logger = VerdictLogger()
    logs = logger.query_logs(decision=decision, layer=layer, limit=limit)
    counts = logger.count_by_decision()
    return {
        "logs": logs,
        "total": sum(counts.values()),
        "counts": counts,
    }


@app.get("/logs/{session_id}")
def get_session_logs(session_id: str) -> dict[str, Any]:
    logger = VerdictLogger()
    logs = logger.fetch_by_session(session_id, descending=True)
    return {
        "session_id": session_id,
        "logs": logs,
    }


@app.get("/viewer")
def viewer() -> FileResponse:
    return FileResponse(_VIEWER_PATH, media_type="text/html")
