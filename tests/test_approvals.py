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
