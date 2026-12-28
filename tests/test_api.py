from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from gateway.logger import VerdictLogger
from gateway.main import app
from gateway.verdict import Verdict


def test_logs_endpoint_filters_and_counts(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "api_logs.db"
    monkeypatch.setenv("WARDEN_DB_PATH", str(db_path))
    monkeypatch.setenv("WARDEN_ADMIN_KEY", "test-key")
    headers = {"X-Warden-Key": "test-key"}

    logger = VerdictLogger(db_path=db_path)
    logger.log("sess-1", Verdict(decision="allow", layer="input", reason="ok", score=0.0))
    logger.log(
        "sess-1",
        Verdict(decision="flag", layer="context", reason="suspicious", score=0.9, span="notice"),
    )
    logger.log(
        "sess-2",
        Verdict(
            decision="block",
            layer="tool_guard",
            reason="blocked",
            score=1.0,
            span="confidential.xlsx",
        ),
        tool_name="read_file",
        tool_args={"path": "confidential.xlsx"},
        execution_status="blocked",
    )

    client = TestClient(app)

    all_res = client.get("/logs", headers=headers)
    assert all_res.status_code == 200
    body = all_res.json()
    assert body["total"] == 3
    assert body["counts"] == {"allow": 1, "flag": 1, "block": 1}
    assert len(body["logs"]) == 3

    filtered_res = client.get(
        "/logs",
        params={"decision": "block", "layer": "tool_guard", "limit": 10},
        headers=headers,
    )
    assert filtered_res.status_code == 200
    fbody = filtered_res.json()
    assert len(fbody["logs"]) == 1
    assert fbody["logs"][0]["span"] == "confidential.xlsx"
    assert fbody["total"] == 3

    sess_res = client.get("/logs/sess-1", headers=headers)
    assert sess_res.status_code == 200
    sbody = sess_res.json()
    assert sbody["session_id"] == "sess-1"
    assert len(sbody["logs"]) == 2
    assert {item["decision"] for item in sbody["logs"]} == {"allow", "flag"}


def test_viewer_endpoint_serves_html() -> None:
    client = TestClient(app)
    res = client.get("/viewer")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")
    assert "WardenAI Security Log Viewer" in res.text
