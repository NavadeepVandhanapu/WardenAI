from __future__ import annotations

from gateway.verdict import Verdict
from guards.classifier import classify
from guards.normalize import normalize_input_text


def normalize_input(text: str) -> str:
    """Apply shared NFKC normalization, strip zero-width/control chars, and append decoded payloads."""
    return normalize_input_text(text, include_decoded=True)


def check_input(user_message: str) -> Verdict:
    """Normalize and classify user input with input-mode rules; allow or flag only (never block)."""
    result = classify(user_message, mode="input")

    if result.label == "injection":
        tier_tag = "high" if result.tier == "high" else "warn"
        if result.matched_rules:
            reason = (
                f"Input flagged [{tier_tag}] ({', '.join(result.matched_rules)}; "
                f"score={result.score:.2f}, rules={result.rules_version})"
            )
        else:
            reason = (
                f"Input flagged [{tier_tag}] by classifier "
                f"(score={result.score:.2f}, raw={result.raw_model_score:.2f}, model={result.model_version})"
            )
        span = result.matched_spans[0] if result.matched_spans else None
        return Verdict(
            decision="flag",
            layer="input",
            reason=reason,
            score=result.score,
            span=span,
        )

    return Verdict(
        decision="allow",
        layer="input",
        reason="Input allowed",
        score=result.score,
    )
