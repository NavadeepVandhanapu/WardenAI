from fastapi.testclient import TestClient
from gateway.main import app

client = TestClient(app)


def test_submit_approval_request():
    response = client.post("/api/approvals/", json={
        "title": "Automated test",
        "description": "Testing submission",
        "requested_by": "Tester",
    })
    assert response.status_code == 200
    assert response.json()["status"] == "pending"


def test_get_approval_requests():
    response = client.get("/api/approvals/")
    assert response.status_code == 200
    assert "requests" in response.json()


def test_approve_request():
    created = client.post("/api/approvals/", json={
        "title": "Approval test",
        "description": "Testing approval",
        "requested_by": "Tester",
    })
    request_id = created.json()["id"]

    response = client.post(
        f"/api/approvals/{request_id}/review",
        json={
            "decision": "approved",
            "reviewed_by": "Admin",
            "comment": "Approved",
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "approved"


def test_reject_request():
    created = client.post("/api/approvals/", json={
        "title": "Rejection test",
        "description": "Testing rejection",
        "requested_by": "Tester",
    })
    request_id = created.json()["id"]

    response = client.post(
        f"/api/approvals/{request_id}/review",
        json={
            "decision": "rejected",
            "reviewed_by": "Admin",
            "comment": "Rejected",
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "rejected"


def test_prevent_duplicate_review():
    created = client.post("/api/approvals/", json={
        "title": "Duplicate test",
        "description": "Testing duplicate review",
        "requested_by": "Tester",
    })
    request_id = created.json()["id"]

    review_data = {
        "decision": "approved",
        "reviewed_by": "Admin",
        "comment": "First review",
    }

    first = client.post(
        f"/api/approvals/{request_id}/review",
        json=review_data,
    )
    second = client.post(
        f"/api/approvals/{request_id}/review",
        json=review_data,
    )

    assert first.status_code == 200
    assert second.status_code == 409


def test_submit_detailed_approval_request_and_filter():
    created = client.post("/api/approvals/", json={
        "title": "Read restricted HR file",
        "description": "Employee requested access to Q4 payroll summary for audit reconciliation.",
        "requested_by": "roshini.maidam@company.com",
        "request_type": "file_access",
        "risk_level": "high",
        "target_resource": "payroll_q4.xlsx",
        "action_payload": '{"tool": "read_file", "path": "payroll_q4.xlsx"}',
        "guard_layer": "tool_guard",
        "reason": "Restricted resource policy requires Security Inspector approval",
    })
    assert created.status_code == 200
    body = created.json()
    assert body["request_type"] == "file_access"
    assert body["risk_level"] == "high"
    assert body["target_resource"] == "payroll_q4.xlsx"
    assert body["guard_layer"] == "tool_guard"
    assert body["reason"] == "Restricted resource policy requires Security Inspector approval"

    filtered = client.get("/api/approvals/?request_type=file_access")
    assert filtered.status_code == 200
    assert any(r["id"] == body["id"] for r in filtered.json()["requests"])


def test_invalid_risk_level_rejected():
    resp = client.post("/api/approvals/", json={
        "title": "Bad risk level",
        "description": "Testing validation",
        "requested_by": "Tester",
        "risk_level": "extreme",
    })
    assert resp.status_code == 400
