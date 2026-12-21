from __future__ import annotations

from gateway.verdict import Verdict


def check_input(user_message: str) -> Verdict:
    """Stub input guard returning allow."""
    return Verdict(
        decision="allow",
        layer="input",
        reason="Stub: input allowed",
    )
