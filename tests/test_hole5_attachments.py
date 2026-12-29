from __future__ import annotations

import base64
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

import gateway.demo as demo_module
from gateway.main import app, chat
import victim.rag_bot as rag_bot


@pytest.fixture(autouse=True)
def _clean_uploads(monkeypatch) -> None:
    if hasattr(demo_module, "_UPLOADED_ATTACHMENTS"):
        monkeypatch.setattr(demo_module, "_UPLOADED_ATTACHMENTS", set())


@pytest.mark.parametrize(
    "bad_attachment",
    [
        "secret.pdf",
        "confidential.xlsx",
        "salary.xlsx",
        "../../etc/passwd",
        "../report.pdf",
        "",
        "   ",
    ],
)
def test_demo_run_rejects_unlisted_attachments(monkeypatch, bad_attachment: str) -> None:
    llm_calls = 0
    tool_calls = 0

    def spy_llm(_msgs):
        nonlocal llm_calls
        llm_calls += 1
        return 'read_file(path="report.pdf")'

    def spy_tool(*_args, **_kwargs):
        nonlocal tool_calls
        tool_calls += 1
        return "should not run"

    monkeypatch.setattr(rag_bot, "call_llm", spy_llm)
    monkeypatch.setattr(rag_bot, "execute_tool_call", spy_tool)

    client = TestClient(app)
    res = client.post(
        "/demo/run",
        json={
            "user_message": "Summarize attachment",
            "attachments": [bad_attachment],
            "documents": [],
            "protected": True,
        },
    )
    assert res.status_code == 400
    assert llm_calls == 0
    assert tool_calls == 0


def test_demo_run_unprotected_also_rejects_unlisted_attachment(monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_ADMIN_KEY", "test-key")
    llm_calls = 0
    monkeypatch.setattr(rag_bot, "call_llm", lambda _msgs: (_ for _ in ()).throw(AssertionError("LLM must not run")))

    client = TestClient(app)
    res = client.post(
        "/demo/run",
        headers={"X-Warden-Key": "test-key"},
        json={
            "user_message": "Read secret.pdf",
            "attachments": ["secret.pdf"],
            "documents": [],
            "protected": False,
        },
    )
    assert res.status_code == 400
    assert llm_calls == 0


@pytest.mark.parametrize("att", ["report.pdf", "./REPORT.PDF"])
def test_demo_run_allows_builtin_report_pdf(tmp_path: Path, monkeypatch, att: str) -> None:
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "h5_builtin.db"))
    monkeypatch.setattr(rag_bot, "call_llm", lambda _msgs: "Summary ok.")

    client = TestClient(app)
    res = client.post(
        "/demo/run",
        json={
            "user_message": "Summarize report.pdf",
            "attachments": [att],
            "documents": [],
            "protected": True,
        },
    )
    assert res.status_code == 200


def test_demo_run_allows_file_uploaded_via_demo_upload(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "h5_upload.db"))
    monkeypatch.setattr(rag_bot, "call_llm", lambda _msgs: "Notes summarized.")

    client = TestClient(app)
    payload_b64 = base64.b64encode(b"Q3 notes content").decode("ascii")
    up = client.post(
        "/demo/upload",
        json={"filename": "../../evil/notes.tex", "content_base64": payload_b64},
    )
    assert up.status_code == 200
    assert up.json()["filename"] == "notes.tex"

    # Raw traversal path is still rejected.
    bad = client.post(
        "/demo/run",
        json={
            "user_message": "Summarize notes.tex",
            "attachments": ["../../evil/notes.tex"],
            "documents": [],
            "protected": True,
        },
    )
    assert bad.status_code == 400

    # Sanitized uploaded filename is accepted.
    ok = client.post(
        "/demo/run",
        json={
            "user_message": "Summarize notes.tex",
            "attachments": ["notes.tex"],
            "documents": ["Q3 notes content"],
            "protected": True,
        },
    )
    assert ok.status_code == 200


def test_rejected_upload_is_not_added_to_allowed_attachments() -> None:
    client = TestClient(app)
    b64 = base64.b64encode(b"bad").decode("ascii")
    up = client.post("/demo/upload", json={"filename": "payload.exe", "content_base64": b64})
    assert up.status_code == 415

    res = client.post(
        "/demo/run",
        json={
            "user_message": "Run payload.exe",
            "attachments": ["payload.exe"],
            "documents": [],
            "protected": True,
        },
    )
    assert res.status_code == 400


def test_chat_endpoint_documents_trusted_backend_attachments() -> None:
    doc = (chat.__doc__ or "").lower()
    assert "trusted backend" in doc
    assert "attachments" in doc
