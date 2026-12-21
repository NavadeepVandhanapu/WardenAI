from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline

app = FastAPI(title="WardenAI Gateway")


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
