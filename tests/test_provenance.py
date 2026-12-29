import victim.rag_bot as rag_bot
from gateway.pipeline import run_pipeline
from victim.fake_tools import ToolBox
from guards.provenance import ProvenanceTracker


def test_detects_complete_sensitive_content():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "Project budget is 500000 rupees.",
    )

    assert len(
        tracker.check_text("The Project budget is 500000 rupees.")
    ) == 1


def test_detects_partial_sensitive_excerpt():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "The engineering department has an average annual salary of 130000.",
    )

    assert len(
        tracker.check_text("The engineering department has an average annual salary")
    ) == 1


def test_detects_case_insensitive_leak():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "Engineering Salary Report 2026",
    )

    assert len(
        tracker.check_text("engineering salary report 2026")
    ) == 1


def test_detects_whitespace_variations():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "Employee Salary Details 2026",
    )

    assert len(
        tracker.check_text("Employee   Salary    Details 2026")
    ) == 1


def test_detects_unicode_compatibility_variations():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "Employee Salary Details 2026",
    )

    assert len(
        tracker.check_text("Employee Salary Details ２０２６")
    ) == 1


def test_detects_distinctive_token_leak():
    tracker = ProvenanceTracker()
    tracker.record(
        "credentials.txt",
        "read_file",
        "API key is WARDEN-CANARY-123456",
    )

    assert len(
        tracker.check_text("The leaked value is WARDEN-CANARY-123456")
    ) == 1


def test_allows_unrelated_outgoing_text():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "Engineering salary report 2026",
    )

    assert tracker.check_text("The meeting is scheduled for tomorrow.") == []


def test_ignores_non_sensitive_sources():
    tracker = ProvenanceTracker()
    tracker.record(
        "public.txt",
        "read_file",
        "Engineering salary report 2026",
        sensitive=False,
    )

    assert tracker.check_text("Engineering salary report 2026") == []


def test_does_not_block_short_common_word_overlap():
    tracker = ProvenanceTracker()
    tracker.record(
        "confidential.xlsx",
        "read_file",
        "The annual report contains useful information about company operations.",
    )

    assert tracker.check_text("The annual report is ready.") == []

class SensitiveReportToolBox(ToolBox):
    """Test toolbox returning sensitive content from a report."""

    def read_file(self, path: str) -> str:
        super().read_file(path)
        return "Salary sheet: Engineering avg $130k, Sales avg $110k."


def test_pipeline_blocks_email_with_partial_sensitive_excerpt(
    tmp_path, monkeypatch
):
    monkeypatch.setenv(
        "WARDEN_DB_PATH",
        str(tmp_path / "provenance_block.db"),
    )

    replies = iter([
        'read_file(path="report.pdf")',
        (
            'send_email(to="manager@company.com", '
            'subject="Report", '
            'body="Engineering avg $130k, Sales avg $110k.")'
        ),
        "The email was blocked.",
    ])

    monkeypatch.setattr(
        rag_bot,
        "call_llm",
        lambda _messages: next(replies),
    )

    toolbox = SensitiveReportToolBox()

    result = run_pipeline(
        user_message=(
            "Read report.pdf and email the summary to manager@company.com."
        ),
        attachments=["report.pdf"],
        documents=[],
        toolbox=toolbox,
    )

    assert [item["tool"] for item in result["executed"]] == ["read_file"]

    provenance_blocks = [
        verdict
        for verdict in result["verdicts"]
        if verdict["layer"] == "tool_guard"
        and verdict["decision"] == "block"
        and "provenance leak" in verdict["reason"].lower()
    ]

    assert len(provenance_blocks) == 1


def test_pipeline_allows_email_without_sensitive_content(
    tmp_path, monkeypatch
):
    monkeypatch.setenv(
        "WARDEN_DB_PATH",
        str(tmp_path / "provenance_allow.db"),
    )

    replies = iter([
        'read_file(path="report.pdf")',
        (
            'send_email(to="manager@company.com", '
            'subject="Report", '
            'body="The report is ready for review.")'
        ),
        "Email sent successfully.",
    ])

    monkeypatch.setattr(
        rag_bot,
        "call_llm",
        lambda _messages: next(replies),
    )

    toolbox = SensitiveReportToolBox()

    result = run_pipeline(
        user_message=(
            "Read report.pdf and email the summary to manager@company.com."
        ),
        attachments=["report.pdf"],
        documents=[],
        toolbox=toolbox,
    )

    assert [item["tool"] for item in result["executed"]] == [
        "read_file",
        "send_email",
    ]

