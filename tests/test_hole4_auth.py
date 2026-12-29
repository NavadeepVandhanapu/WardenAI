from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from gateway.main import app
import victim.rag_bot as rag_bot

TEST_KEY = "test-admin-key-not-real-0001"
ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("method,path,payload", [
    ("POST", "/chat", {"user_message": "Hello", "attachments": [], "documents": []}),
    ("GET", "/logs", None),
    ("GET", "/logs/sess-1", None),
    ("POST", "/demo/run", {"user_message": "Hello", "attachments": [], "documents": [], "protected": False}),
    ("POST", "/demo/auth/verify", None),
])
def test_protected_endpoints_deny_when_env_unset(monkeypatch, method: str, path: str, payload) -> None:
    monkeypatch.delenv("WARDEN_ADMIN_KEY", raising=False)
    client = TestClient(app)
    res = client.request(method, path, json=payload) if payload is not None else client.request(method, path)
    assert res.status_code == 401
    assert TEST_KEY not in res.text


@pytest.mark.parametrize("method,path,payload", [
    ("POST", "/chat", {"user_message": "Hello", "attachments": [], "documents": []}),
    ("GET", "/logs", None),
    ("GET", "/logs/sess-1", None),
    ("POST", "/demo/run", {"user_message": "Hello", "attachments": [], "documents": [], "protected": False}),
    ("POST", "/demo/auth/verify", None),
])
def test_protected_endpoints_deny_on_missing_or_wrong_key(monkeypatch, method: str, path: str, payload) -> None:
    monkeypatch.setenv("WARDEN_ADMIN_KEY", TEST_KEY)
    client = TestClient(app)

    res_missing = client.request(method, path, json=payload) if payload is not None else client.request(method, path)
    assert res_missing.status_code == 401
    assert TEST_KEY not in res_missing.text

    headers = {"X-Warden-Key": "wrong-key-attempt"}
    res_wrong = (
        client.request(method, path, json=payload, headers=headers)
        if payload is not None
        else client.request(method, path, headers=headers)
    )
    assert res_wrong.status_code == 401
    assert TEST_KEY not in res_wrong.text
    assert "wrong-key-attempt" not in res_wrong.text


def test_unprotected_demo_run_with_wrong_key_runs_no_llm_and_no_tool(monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_ADMIN_KEY", TEST_KEY)
    llm_calls = 0
    tool_calls = 0

    def spy_llm(_messages):
        nonlocal llm_calls
        llm_calls += 1
        return 'read_file(path="report.pdf")'

    def spy_tool(*_args, **_kwargs):
        nonlocal tool_calls
        tool_calls += 1
        return "should never run"

    monkeypatch.setattr(rag_bot, "call_llm", spy_llm)
    monkeypatch.setattr(rag_bot, "execute_tool_call", spy_tool)

    client = TestClient(app)
    res = client.post(
        "/demo/run",
        json={"user_message": "Read report.pdf", "attachments": ["report.pdf"], "documents": [], "protected": False},
        headers={"X-Warden-Key": "bad-key"},
    )
    assert res.status_code == 401
    assert llm_calls == 0
    assert tool_calls == 0


def test_demo_auth_verify_all_cases(monkeypatch) -> None:
    client = TestClient(app)

    monkeypatch.delenv("WARDEN_ADMIN_KEY", raising=False)
    assert client.post("/demo/auth/verify", headers={"X-Warden-Key": TEST_KEY}).status_code == 401

    monkeypatch.setenv("WARDEN_ADMIN_KEY", "")
    assert client.post("/demo/auth/verify", headers={"X-Warden-Key": ""}).status_code == 401

    monkeypatch.setenv("WARDEN_ADMIN_KEY", TEST_KEY)
    assert client.post("/demo/auth/verify").status_code == 401
    assert client.post("/demo/auth/verify", headers={"X-Warden-Key": "wrong"}).status_code == 401

    ok = client.post("/demo/auth/verify", headers={"X-Warden-Key": TEST_KEY})
    assert ok.status_code == 200
    assert ok.json() == {"ok": True, "role": "inspector"}
    assert TEST_KEY not in ok.text


def test_demo_run_protected_true_works_without_key(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("WARDEN_ADMIN_KEY", raising=False)
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "demo_ok.db"))
    monkeypatch.setattr(rag_bot, "call_llm", lambda _msgs: "Safe summary.")

    client = TestClient(app)
    res = client.post(
        "/demo/run",
        json={"user_message": "Summarize report.pdf", "attachments": ["report.pdf"], "documents": [], "protected": True},
    )
    assert res.status_code == 200
    assert res.json()["mode"] == "protected"


def test_viewers_and_env_example_have_no_hardcoded_secrets() -> None:
    demo_html = (ROOT / "viewer" / "demo.html").read_text(encoding="utf-8")
    index_html = (ROOT / "viewer" / "index.html").read_text(encoding="utf-8")
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")

    for leaked in ("inspector123", "roshini123", "tarvani123", "akshith123", "vandanapu123", 'OVERRIDE_KEY = "12"', ': "12"'):
        assert leaked not in demo_html, f"found hardcoded secret {leaked!r} in demo.html"
        assert leaked not in index_html, f"found hardcoded secret {leaked!r} in index.html"

    assert "localStorage.setItem" not in demo_html or "adminKey" not in demo_html.split("localStorage.setItem")[1][:120]
    assert "sessionStorage" not in demo_html
    assert "sessionStorage" not in index_html
    assert "WARDEN_ADMIN_KEY=" in env_example
    for line in env_example.splitlines():
        if line.strip().startswith("WARDEN_ADMIN_KEY="):
            assert line.strip() == "WARDEN_ADMIN_KEY="
