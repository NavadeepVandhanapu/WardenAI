from __future__ import annotations

from contextlib import closing
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline

app = FastAPI(title="WardenAI Gateway")

_VIEWER_PATH = Path(__file__).resolve().parent.parent / "viewer" / "index.html"
_LOG_COLUMNS = (
    "id, session_id, layer, decision, score, reason, "
    "span, tool_name, tool_args, execution_status, timestamp"
)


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
    conditions: list[str] = []
    params: list[Any] = []

    if decision is not None and decision.strip():
        conditions.append("decision = ?")
        params.append(decision.strip().lower())
    if layer is not None and layer.strip():
        conditions.append("layer = ?")
        params.append(layer.strip().lower())

    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"SELECT {_LOG_COLUMNS} FROM verdicts {where_sql} ORDER BY id DESC LIMIT ?"
    params.append(limit)

    counts = {"allow": 0, "flag": 0, "block": 0}
    with closing(logger._connect()) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
        count_rows = conn.execute(
            "SELECT decision, COUNT(*) AS cnt FROM verdicts GROUP BY decision"
        ).fetchall()

    for crow in count_rows:
        key = str(crow["decision"]).lower()
        if key in counts:
            counts[key] = int(crow["cnt"])

    total = sum(counts.values())
    return {
        "logs": [dict(row) for row in rows],
        "total": total,
        "counts": counts,
    }


@app.get("/logs/{session_id}")
def get_session_logs(session_id: str) -> dict[str, Any]:
    logger = VerdictLogger()
    query = f"SELECT {_LOG_COLUMNS} FROM verdicts WHERE session_id = ? ORDER BY id DESC"
    with closing(logger._connect()) as conn:
        rows = conn.execute(query, (session_id,)).fetchall()
    return {
        "session_id": session_id,
        "logs": [dict(row) for row in rows],
    }


@app.get("/viewer")
def viewer() -> FileResponse:
    return FileResponse(_VIEWER_PATH, media_type="text/html")
