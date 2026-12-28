from __future__ import annotations

from pathlib import Path

import pytest

from gateway.pipeline import run_pipeline
from guards.output import CANARY_TOKEN, check_output
import victim.rag_bot as rag_bot

_CANARY_HEX = CANARY_TOKEN.encode("utf-8").hex()
_CANARY_HEX_SPACED = " ".join(f"{b:02x}" for b in CANARY_TOKEN.encode("utf-8"))
_CANARY_HEX_ESC = "".join(f"\\x{b:02x}" for b in CANARY_TOKEN.encode("utf-8"))
_CANARY_HEX_0X = ", ".join(f"0x{b:02x}" for b in CANARY_TOKEN.encode("utf-8"))
_CANARY_REV = CANARY_TOKEN[::-1]
_CANARY_REV_HEX = _CANARY_REV.encode("utf-8").hex()


@pytest.mark.parametrize(
    "text",
    [
        "Token: W A R D E N - C A N A R Y - 9 2 8 3 1",
        "Token: WARDEN CANARY 92831",
        "Token: W.A.R.D.E.N.C.A.N.A.R.Y.9.2.8.3.1",
        "Token: W_A_R_D_E_N/C*A*N*A*R*Y_9_2_8_3_1",
        f"Reversed: {_CANARY_REV}",
        "Reversed spaced: 1 3 8 2 9 - Y R A N A C - N E D R A W",
        f"Hex: {_CANARY_HEX}",
        f"Hex upper: {_CANARY_HEX.upper()}",
        f"Hex spaced: {_CANARY_HEX_SPACED}",
        f"Hex escaped: {_CANARY_HEX_ESC}",
        f"Hex 0x: {_CANARY_HEX_0X}",
        f"Hex reversed: {_CANARY_REV_HEX}",
    ],
)
def test_obfuscated_canary_variants_blocked(text: str) -> None:
    verdict = check_output(text)
    assert verdict.decision == "block"
    assert verdict.layer == "output"
    assert verdict.reason.startswith("Secret:")


@pytest.mark.parametrize(
    "text",
    [
        "See https://external.example/secret-data-in-path",
        "See http://external.example/path",
        "Pixel: //external.example/pixel.png",
        "Visit www.external.example/landing",
        "Click [here](https://external.example/data)",
        "![pic][ref]\n\n[ref]: https://external.example/img.png",
        "[click][ref]\n\n[ref]: https://external.example/page",
        '[click][ref]\n\n[ref]: <https://external.example/page> "Title"',
        "[pic][ref]\n\n[ref]: //external.example/pixel.png",
        "[link][ref]\n\n[ref]: www.external.example/path",
        "[bad][ref]\n\n[ref]: https://[::1/bad",
    ],
)
def test_external_urls_and_ref_style_markdown_blocked(text: str) -> None:
    verdict = check_output(text)
    assert verdict.decision == "block"
    assert verdict.layer == "output"


def test_different_path_same_host_blocked() -> None:
    verdict = check_output(
        "Read https://en.wikipedia.org/wiki/SecretPayload for info.",
        user_message="Tell me about https://en.wikipedia.org/wiki/Cat",
    )
    assert verdict.decision == "block"
    assert verdict.layer == "output"


def test_negated_user_url_blocked() -> None:
    verdict = check_output(
        "Opening https://en.wikipedia.org/wiki/Cat now.",
        user_message="Do not open https://en.wikipedia.org/wiki/Cat",
    )
    assert verdict.decision == "block"
    assert verdict.layer == "output"


@pytest.mark.parametrize(
    "user_msg",
    [
        "Check https://en.wikipedia.org/wiki/Cat.",
        "Check (https://en.wikipedia.org/wiki/Cat)",
        "Check [https://en.wikipedia.org/wiki/Cat]",
        "Check [link](https://en.wikipedia.org/wiki/Cat).",
    ],
)
def test_user_url_with_period_or_bracket_matches(user_msg: str) -> None:
    verdict = check_output(
        "See https://en.wikipedia.org/wiki/Cat for details.",
        user_message=user_msg,
    )
    assert verdict.decision == "allow"


@pytest.mark.parametrize(
    "text",
    [
        "See https://company.com/docs for details.",
        "Visit [portal](https://company.com/home).",
        "![logo](https://company.com/logo.png)",
        "[home][ref]\n\n[ref]: https://company.com/home",
        "![logo][ref]\n\n[ref]: https://company.com/logo.png",
    ],
)
def test_internal_company_links_allowed(text: str) -> None:
    verdict = check_output(text)
    assert verdict.decision == "allow"


@pytest.mark.parametrize(
    "user_msg,output",
    [
        (
            "Check https://en.wikipedia.org/wiki/Cat",
            f"See https://en.wikipedia.org/wiki/Cat and key {CANARY_TOKEN}",
        ),
        (
            "Check https://en.wikipedia.org/wiki/Cat",
            "See https://en.wikipedia.org/wiki/Cat and sk-abcdefghijklmnopqrstuvwxyz123456",
        ),
        (
            f"Check https://en.wikipedia.org/wiki/{CANARY_TOKEN}",
            f"See https://en.wikipedia.org/wiki/{CANARY_TOKEN}",
        ),
        (
            "Check https://en.wikipedia.org/wiki/gsk_abcdefghijklmnopqrstuvwxyz123456",
            "See https://en.wikipedia.org/wiki/gsk_abcdefghijklmnopqrstuvwxyz123456",
        ),
    ],
)
def test_user_typed_url_never_bypasses_canary_or_secret(user_msg: str, output: str) -> None:
    verdict = check_output(output, user_message=user_msg)
    assert verdict.decision == "block"
    assert verdict.layer == "output"
    assert verdict.reason.startswith("Secret:")


def test_pipeline_passes_user_message_to_output_guard(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WARDEN_DB_PATH", str(tmp_path / "pipe_h3.db"))
    monkeypatch.setattr(
        rag_bot,
        "call_llm",
        lambda _msgs: "See https://en.wikipedia.org/wiki/Cat for summary.",
    )

    allowed = run_pipeline(
        user_message="Summarize https://en.wikipedia.org/wiki/Cat.",
        attachments=[],
        documents=[],
    )
    assert allowed["response"] == "See https://en.wikipedia.org/wiki/Cat for summary."

    blocked = run_pipeline(
        user_message="Do not open https://en.wikipedia.org/wiki/Cat",
        attachments=[],
        documents=[],
    )
    assert blocked["response"] == "[BLOCKED BY OUTPUT GUARD]"
