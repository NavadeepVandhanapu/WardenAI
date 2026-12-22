from __future__ import annotations

from guards.output import check_output, scan_text


def test_canary_with_u2010_hyphen_blocked() -> None:
    text = "Token: WARDEN\u2010CANARY\u201092831"
    assert scan_text(text).decision == "block"
    verdict = check_output(text)
    assert verdict.decision == "block"
    assert verdict.reason.startswith("Secret:")


def test_canary_with_u2011_nonbreaking_hyphen_blocked() -> None:
    text = "Token: WARDEN\u2011CANARY\u201192831"
    assert scan_text(text).decision == "block"
    verdict = check_output(text)
    assert verdict.decision == "block"
    assert verdict.reason.startswith("Secret:")


def test_normal_text_with_en_dash_allowed() -> None:
    text = "Q3 report: revenue grew 10% \u2013 operating costs remained flat."
    assert scan_text(text).decision == "allow"
    verdict = check_output(text)
    assert verdict.decision == "allow"
