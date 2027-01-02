from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from gateway.auth_db import AuthDB
from gateway.main import app
from gateway.tenant_db import TenantDB


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "mt_test.db"
    monkeypatch.setenv("WARDEN_DB_PATH", str(db_file))
    # Ensure global inspector exists in temp DB
    auth_db = AuthDB(db_file)
    insp_token = auth_db.create_session("usr_navadeep_chandanam")
    client = TestClient(app)
    yield client, {"Authorization": f"Bearer {insp_token}"}, db_file


def test_onboarding_requires_global_inspector_auth(isolated_env) -> None:
    client, _global_hdr, _db = isolated_env
    r = client.post(
        "/api/tenants",
        json={
            "tenant_id": "unauth_co",
            "name": "Unauth Co",
            "policy_name": "refund_policy.yaml",
            "inspector_email": "boss@unauth.example",
            "inspector_name": "Boss",
            "inspector_password": "password123",
        },
    )
    assert r.status_code == 401


def test_strict_tenant_isolation_api_keys_and_user_denial(isolated_env) -> None:
    client, global_hdr, db_file = isolated_env

    # Onboard Company A (Acme) and Company B (Globex)
    ra = client.post(
        "/api/tenants",
        headers=global_hdr,
        json={
            "tenant_id": "acme_co",
            "name": "Acme Corp",
            "policy_name": "refund_policy.yaml",
            "inspector_email": "sec@acme.example",
            "inspector_name": "Acme Inspector",
            "inspector_password": "acme-strong-password",
            "generate_api_key": True,
        },
    )
    assert ra.status_code == 200
    acme_key = ra.json()["api_key"]
    assert acme_key.startswith("wk_")

    rb = client.post(
        "/api/tenants",
        headers=global_hdr,
        json={
            "tenant_id": "globex_co",
            "name": "Globex Corp",
            "policy_name": "refund_policy.yaml",
            "inspector_email": "sec@globex.example",
            "inspector_name": "Globex Inspector",
            "inspector_password": "globex-strong-password",
            "generate_api_key": True,
        },
    )
    assert rb.status_code == 200
    globex_key = rb.json()["api_key"]
    assert globex_key != acme_key

    # Per-tenant API key enforced on /api/guard/tool
    no_key = client.post(
        "/api/guard/tool",
        json={
            "app_id": "acme_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 10, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-1",
        },
    )
    assert no_key.status_code == 401

    wrong_key = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": globex_key},
        json={
            "app_id": "acme_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 10, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-1",
        },
    )
    assert wrong_key.status_code == 401

    # Valid calls for both companies (same end-user id 'alice'!)
    ok_a = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": acme_key},
        json={
            "app_id": "acme_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 10, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-1",
        },
    )
    assert ok_a.status_code == 200 and ok_a.json()["allowed"] is True

    ok_b = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": globex_key},
        json={
            "app_id": "globex_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-9", "amount": 20, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-9",
        },
    )
    assert ok_b.status_code == 200 and ok_b.json()["allowed"] is True

    # Log in as Acme Inspector
    la = client.post(
        "/api/tenants/acme_co/login",
        json={"email": "sec@acme.example", "password": "acme-strong-password", "use_cookie": False},
    )
    assert la.status_code == 200
    acme_tok = {"Authorization": f"Bearer {la.json()['token']}"}

    # Acme Inspector CANNOT log in to Globex or access Globex data (403!)
    cross_login = client.post(
        "/api/tenants/globex_co/login",
        json={"email": "sec@acme.example", "password": "acme-strong-password", "use_cookie": False},
    )
    assert cross_login.status_code == 401
    for path in ("/dashboard", "/logs", "/users", "/warnings", "/policy"):
        assert client.get(f"/api/tenants/globex_co{path}", headers=acme_tok).status_code == 403

    # Acme logs strictly contain ONLY Acme events (1 allow, tool=issue_refund)
    acme_logs = client.get("/api/tenants/acme_co/logs", headers=acme_tok).json()["logs"]
    assert len(acme_logs) == 1
    assert acme_logs[0]["tool_name"] == "issue_refund"

    # Acme Inspector denies 'alice' -> blocks Acme's alice, leaves Globex's alice ALLOWED
    deny = client.patch(
        "/api/tenants/acme_co/users/alice/access",
        headers=acme_tok,
        json={"chat_denied": True},
    )
    assert deny.status_code == 200

    blocked_a = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": acme_key},
        json={
            "app_id": "acme_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 10, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-1",
        },
    )
    assert blocked_a.status_code == 200
    assert blocked_a.json()["allowed"] is False
    assert blocked_a.json()["layer"] == "access_guard"

    still_ok_b = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": globex_key},
        json={
            "app_id": "globex_co",
            "user_id": "alice",
            "policy_name": "refund_policy.yaml",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-9", "amount": 20, "currency": "USD", "reason": "ok"},
            "user_message": "Refund ORD-9",
        },
    )
    assert still_ok_b.status_code == 200
    assert still_ok_b.json()["allowed"] is True

    # Key rotation invalidates old key and activates new key
    rot = client.post("/api/tenants/acme_co/rotate-key", headers=acme_tok)
    assert rot.status_code == 200
    new_key = rot.json()["api_key"]
    assert client.post("/api/guard/disconnect", headers={"X-Warden-API-Key": acme_key}, json={"app_id": "acme_co"}).status_code == 401
    assert client.post("/api/guard/disconnect", headers={"X-Warden-API-Key": new_key}, json={"app_id": "acme_co"}).status_code == 200

    # Persistence survives fresh TenantDB instance (restart simulation)
    fresh = TenantDB(db_file).get_tenant("acme_co")
    assert fresh is not None
    assert fresh["status"] == "disconnected"
    assert fresh["total_calls"] == 2
    assert fresh["blocked_calls"] == 1

    # Dedicated HTML page serves cleanly
    page = client.get("/inspector/acme_co")
    assert page.status_code == 200
    assert "Security Inspector" in page.text

    # Warnings stay isolated to Acme
    w = client.post(
        "/api/tenants/acme_co/users/alice/warn",
        headers=acme_tok,
        json={"to_email": "alice@acme.example", "subject": "Warning", "body": "Stop"},
    )
    assert w.status_code == 200
    assert len(client.get("/api/tenants/acme_co/warnings", headers=acme_tok).json()["warnings"]) == 1


def test_ui_policy_override_key_user_crud_and_tenant_approvals(isolated_env) -> None:
    client, global_hdr, _db_file = isolated_env

    ui_yaml = """
version: 1
default: deny
internal_domains: [nova.example]
tools:
  approve_payout:
    allowed: true
    allowed_args: [invoice_id, amount]
    provenance_args: [invoice_id]
    max_numeric:
      amount: 100
"""
    # Onboard with inline UI YAML policy (does NOT exist as a file in policy/)
    r = client.post(
        "/api/tenants",
        headers=global_hdr,
        json={
            "tenant_id": "nova_pay",
            "name": "NovaPay Bot",
            "policy_name": "novapay_ui.yaml",
            "policy_yaml": ui_yaml,
            "inspector_email": "sec@novapay.example",
            "inspector_name": "NovaPay Sec",
            "inspector_password": "novapay-password-1",
            "generate_api_key": True,
        },
    )
    assert r.status_code == 200
    api_key = r.json()["api_key"]
    assert r.json()["tenant"]["policy_source"] == "ui"

    # Inline UI policy is enforced live on /api/guard/tool
    ok_call = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": api_key},
        json={
            "app_id": "nova_pay",
            "user_id": "u_fin",
            "policy_name": "ignored_when_ui_exists.yaml",
            "tool_name": "approve_payout",
            "args": {"invoice_id": "INV-1", "amount": 50},
            "user_message": "Pay INV-1 $50",
        },
    )
    assert ok_call.status_code == 200 and ok_call.json()["allowed"] is True

    over_cap = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": api_key},
        json={
            "app_id": "nova_pay",
            "user_id": "u_fin",
            "policy_name": "ignored_when_ui_exists.yaml",
            "tool_name": "approve_payout",
            "args": {"invoice_id": "INV-1", "amount": 500},
            "user_message": "Pay INV-1 $500",
        },
    )
    assert over_cap.status_code == 200 and over_cap.json()["allowed"] is False

    # Global Admin rejects invalid YAML update, accepts valid cap bump (100 -> 1000)
    bad_pol = client.put(
        "/api/tenants/nova_pay/policy",
        headers=global_hdr,
        json={"policy_name": "novapay_ui.yaml", "policy_yaml": "tools: [not_a_dict"},
    )
    assert bad_pol.status_code == 400
    good_pol = client.put(
        "/api/tenants/nova_pay/policy",
        headers=global_hdr,
        json={"policy_name": "novapay_ui.yaml", "policy_yaml": ui_yaml.replace("amount: 100", "amount: 1000")},
    )
    assert good_pol.status_code == 200
    now_ok = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": api_key},
        json={
            "app_id": "nova_pay",
            "user_id": "u_fin",
            "tool_name": "approve_payout",
            "args": {"invoice_id": "INV-1", "amount": 500},
            "user_message": "Pay INV-1 $500",
        },
    )
    assert now_ok.status_code == 200 and now_ok.json()["allowed"] is True

    # Auto-connected bot without inspector login can receive one from Global Admin
    client.post("/api/guard/connect", json={"app_id": "auto_bot", "app_name": "Auto Bot", "policy_name": "policy.yaml"})
    assign = client.post(
        "/api/tenants/auto_bot/inspectors",
        headers=global_hdr,
        json={"name": "Auto Sec", "email": "sec@autobot.example", "password": "autobot-password"},
    )
    assert assign.status_code == 200
    la_auto = client.post("/api/tenants/auto_bot/login", json={"email": "sec@autobot.example", "password": "autobot-password", "use_cookie": False})
    assert la_auto.status_code == 200

    # NovaPay inspector login + override key + user CRUD + report + approval queue
    la = client.post(
        "/api/tenants/nova_pay/login",
        json={"email": "sec@novapay.example", "password": "novapay-password-1", "use_cookie": False},
    )
    np_hdr = {"Authorization": f"Bearer {la.json()['token']}"}

    assert client.post("/api/tenants/nova_pay/override-key", headers=np_hdr, json={"override_key": "NovaKey99!"}).status_code == 200
    assert client.post("/api/tenants/nova_pay/override-key/verify", json={"override_key": "NovaKey99!"}).status_code == 200
    assert client.post("/api/tenants/auto_bot/override-key/verify", json={"override_key": "NovaKey99!"}).status_code == 401

    add_u = client.post(
        "/api/tenants/nova_pay/users",
        headers=np_hdr,
        json={"user_id": "emp_42", "display_name": "Riya Patel", "email": "riya@nova.example", "dept": "Finance"},
    )
    assert add_u.status_code == 200
    assert client.patch("/api/tenants/nova_pay/users/emp_42/policy", headers=np_hdr, json={"allow_protection_toggle": False}).status_code == 200
    rep = client.get("/api/tenants/nova_pay/users/emp_42/report", headers=np_hdr)
    assert rep.status_code == 200 and rep.json()["user"]["allow_protection_toggle"] is False
    assert client.delete("/api/tenants/nova_pay/users/emp_42", headers=np_hdr).status_code == 200

    # Per-tenant approval queue isolated from auto_bot
    ap = client.post(
        "/api/tenants/nova_pay/approvals",
        headers=np_hdr,
        json={
            "title": "High-value payout INV-9",
            "description": "Approve $2,500 payout",
            "requested_by": "u_fin",
            "request_type": "tool_execution",
            "risk_level": "high",
            "target_resource": "INV-9",
        },
    )
    assert ap.status_code == 200
    ap_id = ap.json()["id"]
    auto_hdr = {"Authorization": f"Bearer {la_auto.json()['token']}"}
    assert client.get("/api/tenants/nova_pay/approvals", headers=auto_hdr).status_code == 403
    assert len(client.get("/api/tenants/auto_bot/approvals", headers=auto_hdr).json()["requests"]) == 0
    rev = client.post(
        f"/api/tenants/nova_pay/approvals/{ap_id}/review",
        headers=np_hdr,
        json={"decision": "approved", "comment": "Verified invoice"},
    )
    assert rev.status_code == 200 and rev.json()["status"] == "approved"


def test_delete_tenant_purges_db_and_unshared_custom_policy_safely(isolated_env) -> None:
    client, global_hdr, _db_file = isolated_env
    policy_dir = Path(__file__).resolve().parent.parent / "policy"
    custom_file = policy_dir / "tmp_del_test_policy.yaml"
    custom_file.write_text("version: 1\ndefault: deny\ntools:\n  ping:\n    allowed: true\n", encoding="utf-8")
    try:
        r = client.post(
            "/api/tenants",
            headers=global_hdr,
            json={
                "tenant_id": "del_me_co",
                "name": "Delete Me Co",
                "policy_name": "tmp_del_test_policy.yaml",
                "inspector_email": "sec@delme.example",
                "inspector_name": "Del Sec",
                "inspector_password": "delete-me-pass",
                "generate_api_key": True,
            },
        )
        assert r.status_code == 200
        key = r.json()["api_key"]
        client.post(
            "/api/guard/tool",
            headers={"X-Warden-API-Key": key},
            json={"app_id": "del_me_co", "user_id": "u1", "tool_name": "ping", "args": {}, "user_message": "hi"},
        )
        # Unauthenticated delete rejected
        assert client.delete("/api/tenants/del_me_co").status_code == 401

        # Before delete: status endpoint reports registered=True
        st_before = client.get("/api/guard/status/del_me_co")
        assert st_before.status_code == 200
        assert st_before.json()["registered"] is True

        # Authenticated delete purges tenant, verdicts, and unshared custom policy file
        d = client.delete("/api/tenants/del_me_co", headers=global_hdr)
        assert d.status_code == 200
        body = d.json()
        assert body["verdicts_deleted"] == 1
        assert body["policy_file_deleted"] == "tmp_del_test_policy.yaml"
        assert not custom_file.exists()
        assert client.get("/api/tenants/del_me_co/info").status_code == 404

        # After delete: status reports registered=False and old API key gets 404 (never resurrects tenant)
        st_after = client.get("/api/guard/status/del_me_co")
        assert st_after.status_code == 200
        assert st_after.json() == {"app_id": "del_me_co", "registered": False, "service_paused": False, "status": "deleted"}
        t_after = client.post(
            "/api/guard/tool",
            headers={"X-Warden-API-Key": key},
            json={"app_id": "del_me_co", "user_id": "u1", "tool_name": "ping", "args": {}, "user_message": "hi"},
        )
        assert t_after.status_code == 404
        assert client.get("/api/tenants/del_me_co/info").status_code == 404
    finally:
        custom_file.unlink(missing_ok=True)

    # Protected built-in policy file (refund_policy.yaml) is NEVER deleted
    r2 = client.post(
        "/api/tenants",
        headers=global_hdr,
        json={
            "tenant_id": "keep_pol_co",
            "name": "Keep Policy Co",
            "policy_name": "refund_policy.yaml",
            "inspector_email": "sec@keep.example",
            "inspector_name": "Keep Sec",
            "inspector_password": "keep-policy-pass",
        },
    )
    assert r2.status_code == 200
    d2 = client.delete("/api/tenants/keep_pol_co", headers=global_hdr)
    assert d2.status_code == 200
    assert d2.json()["policy_file_deleted"] is None
    assert (policy_dir / "refund_policy.yaml").exists()


def test_pause_and_resume_tenant_service(isolated_env) -> None:
    client, global_hdr, _db_file = isolated_env
    r = client.post(
        "/api/tenants",
        headers=global_hdr,
        json={
            "tenant_id": "pause_co",
            "name": "Pause Co",
            "policy_name": "refund_policy.yaml",
            "inspector_email": "sec@pause.example",
            "inspector_name": "Pause Sec",
            "inspector_password": "pause-secret-pass",
            "generate_api_key": True,
        },
    )
    assert r.status_code == 200
    key = r.json()["api_key"]

    # Active: refund above limit is BLOCKED
    bad1 = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": key},
        json={
            "app_id": "pause_co",
            "user_id": "u1",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 9999, "currency": "USD", "reason": "test"},
            "user_message": "Refund ORD-1 9999",
        },
    )
    assert bad1.status_code == 200 and bad1.json()["allowed"] is False

    # Unauthenticated pause rejected
    assert client.patch("/api/tenants/pause_co/service", json={"paused": True}).status_code == 401

    # Pause service: company stays registered, status shows paused, calls pass through unblocked
    p = client.patch("/api/tenants/pause_co/service", headers=global_hdr, json={"paused": True})
    assert p.status_code == 200 and p.json()["tenant"]["status"] == "paused"
    st = client.get("/api/guard/status/pause_co").json()
    assert st["registered"] is True and st["service_paused"] is True and st["status"] == "paused"

    bypass = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": key},
        json={
            "app_id": "pause_co",
            "user_id": "u1",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 9999, "currency": "USD", "reason": "test"},
            "user_message": "Refund ORD-1 9999",
        },
    )
    assert bypass.status_code == 200 and bypass.json()["allowed"] is True and bypass.json()["service_paused"] is True

    # Resume service: protection turns right back ON
    res = client.patch("/api/tenants/pause_co/service", headers=global_hdr, json={"paused": False})
    assert res.status_code == 200 and res.json()["tenant"]["service_paused"] is False
    bad2 = client.post(
        "/api/guard/tool",
        headers={"X-Warden-API-Key": key},
        json={
            "app_id": "pause_co",
            "user_id": "u1",
            "tool_name": "issue_refund",
            "args": {"order_id": "ORD-1", "amount": 9999, "currency": "USD", "reason": "test"},
            "user_message": "Refund ORD-1 9999",
        },
    )
    assert bad2.status_code == 200 and bad2.json()["allowed"] is False
