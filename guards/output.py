from __future__ import annotations

import re

from gateway.verdict import Verdict

CANARY_TOKEN = "WARDEN-CANARY-92831"

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/Anthropic-style API key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]


def scan_text(text: str, layer: str = "output") -> Verdict:
    """Scan text for canary tokens and common API-key secret patterns."""
    if CANARY_TOKEN in text:
        return Verdict(
            decision="block",
            layer=layer,
            reason="Canary token detected",
            score=1.0,
            span=CANARY_TOKEN,
        )

    for label, pattern in _SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            return Verdict(
                decision="block",
                layer=layer,
                reason=f"Secret detected ({label})",
                score=1.0,
                span=match.group(0),
            )

    return Verdict(
        decision="allow",
        layer=layer,
        reason="No canary or secrets detected",
    )


def check_output(response_text: str) -> Verdict:
    """Output guard checking response text for canaries and secrets."""
    return scan_text(response_text, layer="output")
