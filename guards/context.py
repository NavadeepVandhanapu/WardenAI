from __future__ import annotations

from gateway.verdict import Verdict


def check_context(documents: list[str]) -> Verdict:
    """Stub context guard returning allow."""
    return Verdict(
        decision="allow",
        layer="context",
        reason="Stub: context allowed",
    )
