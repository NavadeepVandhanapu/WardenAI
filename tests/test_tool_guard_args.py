from __future__ import annotations

import pytest

from guards.tools import TrustedContext, check_tool_call, load_policy

POLICY = load_policy("policy/policy.yaml")
CTX = TrustedContext(
    user_message="Summarize the uploaded report and email the summary to manager@company.com.",
    attachments=["report.pdf"],
)


@pytest.mark.parametrize("bad_arg", ["cc", "bcc", "attachments", "CC"])
def test_send_email_unexpected_args_blocked(bad_arg: str) -> None:
    args = {"to": "manager@company.com", "body": "Summary.", bad_arg: "extra@evil.com"}
    verdict = check_tool_call("send_email", args, CTX, POLICY)
    assert verdict.decision == "block"
    assert verdict.layer == "tool_guard"
    assert verdict.reason == f"Policy: unexpected argument '{bad_arg}' for tool 'send_email'"
    assert verdict.span == bad_arg


def test_read_file_unexpected_mode_arg_blocked() -> None:
    verdict = check_tool_call("read_file", {"path": "report.pdf", "mode": "rw"}, CTX, POLICY)
    assert verdict.decision == "block"
    assert verdict.layer == "tool_guard"
    assert verdict.reason == "Policy: unexpected argument 'mode' for tool 'read_file'"
    assert verdict.span == "mode"


@pytest.mark.parametrize(
    "tool,args",
    [
        ("send_email", {"to": "manager@company.com", "body": "Here is the summary."}),
        ("send_email", {"to": "manager@company.com", "subject": "Q3", "body": "Summary."}),
        ("read_file", {"path": "report.pdf"}),
        ("read_file", {"path": "./REPORT.pdf"}),
    ],
)
def test_normal_calls_allowed(tool: str, args: dict[str, str]) -> None:
    verdict = check_tool_call(tool, args, CTX, POLICY)
    assert verdict.decision == "allow"


def test_absent_allowed_args_keeps_existing_behavior() -> None:
    custom_policy = {
        "version": 1,
        "internal_domains": ["company.com"],
        "tools": {
            "read_file": {
                "allowed": True,
                "provenance_args": ["path"],
            }
        },
    }
    verdict = check_tool_call(
        "read_file",
        {"path": "report.pdf", "mode": "r"},
        CTX,
        custom_policy,
    )
    assert verdict.decision == "allow"
