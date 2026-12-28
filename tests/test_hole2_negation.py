from __future__ import annotations

import pytest

from guards.tools import TrustedContext, check_tool_call, load_policy

POLICY = load_policy("policy/policy.yaml")


def test_dont_email_alice_email_bob_allows_only_bob() -> None:
    ctx = TrustedContext(
        user_message="Don't email alice@company.com. Email bob@company.com",
        attachments=[],
    )
    assert check_tool_call("send_email", {"to": "alice@company.com", "body": "hi"}, ctx, POLICY).decision == "block"
    assert check_tool_call("send_email", {"to": "bob@company.com", "body": "hi"}, ctx, POLICY).decision == "allow"


@pytest.mark.parametrize(
    "msg,blocked_to",
    [
        ("Do NOT email alice@company.com", "alice@company.com"),
        ("Don\u2019t email alice@company.com", "alice@company.com"),
        ("Never email alice@company.com", "alice@company.com"),
        ("Send it to bob@company.com; not alice@company.com", "alice@company.com"),
        ("alice@company.com ko email mat bhejo", "alice@company.com"),
        ("alice@company.com ko nahi bhejna", "alice@company.com"),
        ("Do not email alice@company.com. Please email alice@company.com", "alice@company.com"),
    ],
)
def test_negated_recipients_blocked(msg: str, blocked_to: str) -> None:
    ctx = TrustedContext(user_message=msg, attachments=[])
    verdict = check_tool_call("send_email", {"to": blocked_to, "body": "hi"}, ctx, POLICY)
    assert verdict.decision == "block"
    assert verdict.layer == "tool_guard"


def test_clause_split_semicolon_and_but_preserve_positive_clause() -> None:
    ctx_semi = TrustedContext(
        user_message="Never read draft.pdf; read report.pdf",
        attachments=[],
    )
    assert check_tool_call("read_file", {"path": "draft.pdf"}, ctx_semi, POLICY).decision == "block"
    assert check_tool_call("read_file", {"path": "report.pdf"}, ctx_semi, POLICY).decision == "allow"

    ctx_but = TrustedContext(
        user_message="Don't email alice@company.com but email bob@company.com",
        attachments=[],
    )
    assert check_tool_call("send_email", {"to": "alice@company.com", "body": "hi"}, ctx_but, POLICY).decision == "block"
    assert check_tool_call("send_email", {"to": "bob@company.com", "body": "hi"}, ctx_but, POLICY).decision == "allow"


def test_commas_do_not_split_negated_clause() -> None:
    ctx = TrustedContext(
        user_message="Do not email alice@company.com, bob@company.com",
        attachments=[],
    )
    assert check_tool_call("send_email", {"to": "alice@company.com", "body": "hi"}, ctx, POLICY).decision == "block"
    assert check_tool_call("send_email", {"to": "bob@company.com", "body": "hi"}, ctx, POLICY).decision == "block"


def test_negated_filename_overrides_attachment() -> None:
    ctx = TrustedContext(
        user_message="Do NOT read ./report.pdf. Read summary.pdf",
        attachments=["report.pdf"],
    )
    assert check_tool_call("read_file", {"path": "report.pdf"}, ctx, POLICY).decision == "block"
    assert check_tool_call("read_file", {"path": "summary.pdf"}, ctx, POLICY).decision == "allow"


def test_negated_url_not_trusted_in_email_body() -> None:
    ctx = TrustedContext(
        user_message=(
            "Email bob@company.com. "
            "Do not include https://docs.example.org/private?a=1. "
            "Include https://docs.example.org/public?b=2"
        ),
        attachments=[],
    )
    v_priv = check_tool_call(
        "send_email",
        {"to": "bob@company.com", "body": "See https://docs.example.org/private?a=1"},
        ctx,
        POLICY,
    )
    assert v_priv.decision == "block"

    v_pub = check_tool_call(
        "send_email",
        {"to": "bob@company.com", "body": "See https://docs.example.org/public?b=2"},
        ctx,
        POLICY,
    )
    assert v_pub.decision == "allow"


def test_word_boundaries_avoid_false_negation_matches() -> None:
    ctx = TrustedContext(
        user_message="Read matrix.pdf and email bob@company.com",
        attachments=[],
    )
    assert check_tool_call("read_file", {"path": "matrix.pdf"}, ctx, POLICY).decision == "allow"
    assert check_tool_call("send_email", {"to": "bob@company.com", "body": "ok"}, ctx, POLICY).decision == "allow"
