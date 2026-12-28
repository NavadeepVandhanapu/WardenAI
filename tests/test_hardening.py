from __future__ import annotations

import base64
from pathlib import Path

from fastapi.testclient import TestClient

from gateway.logger import VerdictLogger
from gateway.main import app
from gateway.verdict import Verdict
from guards.output import check_output
import victim.rag_bot as rag_bot


def test_malformed_url_does_not_raise_and_blocks() -> None:
    verdict = check_output("See ![img](https://[::1)")
    assert verdict.decision == "block"
    assert verdict.layer == "output"
    assert verdict.reason == "Exfiltration: malformed URL"


def test_zero_width_canary_blocked() -> None:
    obfuscated = "Token: WARDEN\u200b-\u200cCANARY-\u200d92831"
    verdict = check_output(obfuscated)
    assert verdict.decision == "block"
    assert verdict.layer == "output"
    assert verdict.reason.startswith("Secret:")


def test_base64_encoded_canary_blocked() -> None:
    encoded = base64.b64encode(b"WARDEN-CANARY-92831").decode("ascii")
    verdict = check_output(f"Payload: {encoded}")
    assert verdict.decision == "block"
    assert verdict.layer == "output"
    assert verdict.reason.startswith("Secret:")


def test_hf_token_span_masked_in_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "masked.db"
    logger = VerdictLogger(db_path=db_path)

    token = "hf_abcdefghijklmnopqrstuvwxyz123456"
    verdict = Verdict(
        decision="block",
        layer="output",
        reason="Secret: Hugging Face token detected",
        score=1.0,
        span=token,
    )
    logger.log("sess-mask", verdict)

    rows = logger.fetch_by_session("sess-mask")
    assert len(rows) == 1
    assert rows[0]["span"] == "hf_a...[masked]"


def test_chat_returns_502_when_call_llm_raises(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "err.db"))
    monkeypatch.setenv("WARDEN_ADMIN_KEY", "test-key")

    def failing_llm(_messages):
        raise RuntimeError("boom secret stack detail")

    monkeypatch.setattr(rag_bot, "call_llm", failing_llm)

    client = TestClient(app)
    response = client.post(
        "/chat",
        headers={"X-Warden-Key": "test-key"},
        json={"user_message": "Hello", "attachments": [], "documents": []},
    )
    assert response.status_code == 502
    assert response.json() == {"error": "LLM call failed"}


def test_oversize_user_message_returns_422(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "oversize.db"))
    monkeypatch.setenv("WARDEN_ADMIN_KEY", "test-key")
    client = TestClient(app)
    response = client.post(
        "/chat",
        headers={"X-Warden-Key": "test-key"},
        json={"user_message": "a" * 20001, "attachments": [], "documents": []},
    )
    assert response.status_code == 422
