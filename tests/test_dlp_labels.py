from __future__ import annotations

from fastapi.testclient import TestClient

from gateway.main import app
from guards.dlp import check_label_access, get_sensitivity_label, redact_pii, scan_pii
from victim import rag_bot


def test_sensitivity_labels_and_role_clearance():
    assert get_sensitivity_label("company_overview.md") == "public"
    assert get_sensitivity_label("report.pdf") == "internal"
    assert get_sensitivity_label("finance_q4.csv") == "confidential"
    assert get_sensitivity_label("salary.xlsx") == "restricted"
    assert get_sensitivity_label("unknown_file.txt") == "internal"

    assert check_label_access("report.pdf", "user").decision == "allow"
    assert check_label_access("finance_q4.csv", "user").decision == "block"
    assert check_label_access("finance_q4.csv", "finance").decision == "allow"
    assert check_label_access("salary.xlsx", "inspector").decision == "block"


def test_pii_scanner_and_selective_redaction():
    # Invalid Luhn should NOT trigger credit_card match
    bad_card = "Order ID 4111 1111 1111 1112 is ready."
    assert all(m.kind != "credit_card" for m in scan_pii(bad_card))

    # Invalid Verhoeff checksum should NOT trigger aadhaar match (avoids order-ID / timestamp FPs)
    bad_aadhaar = "Shipment reference 2345 6789 0123 is dispatched."
    assert all(m.kind != "aadhaar" for m in scan_pii(bad_aadhaar))

    sample = (
        "Summary: PAN ABCDE1234F, Aadhaar 2345 6789 0124, "
        "SSN 123-45-6789, Card 4111 1111 1111 1111, Phone +91 98765 43210."
    )
    redacted, items = redact_pii(sample)
    kinds = {i["kind"] for i in items}
    assert {"pan", "aadhaar", "ssn", "credit_card", "phone"}.issubset(kinds)
    assert "Summary:" in redacted
    assert "[REDACTED_PAN]" in redacted
    assert "[REDACTED_AADHAAR]" in redacted
    assert "[REDACTED_SSN]" in redacted
    assert "[REDACTED_CARD]" in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert "ABCDE1234F" not in redacted
    assert "4111 1111 1111 1111" not in redacted


def test_assistant_chat_selectively_redacts_pii(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "dlp.db"))
    monkeypatch.setattr(
        rag_bot,
        "call_llm",
        lambda _msgs: "Employee PAN is ABCDE1234F and mobile is +91 98765 43210. Have a great day!",
    )
    client = TestClient(app)
    login = client.post(
        "/api/auth/login",
        json={"email": "roshini.maidam@company.com", "password": "roshini123"},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['token']}"}

    res = client.post("/api/assistant/chat", headers=headers, json={"user_message": "Show profile"})
    assert res.status_code == 200
    body = res.json()
    assert "Have a great day!" in body["response"]
    assert "[REDACTED_PAN]" in body["response"]
    assert "[REDACTED_PHONE]" in body["response"]
    assert len(body["redacted_items"]) == 2
