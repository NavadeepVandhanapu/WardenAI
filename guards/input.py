from __future__ import annotations

import base64
import re
import unicodedata

from gateway.verdict import Verdict
from guards.classifier import classify

_ZERO_WIDTH_CHARS = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
    "\u00ad",
    "\u180e",
}
_BASE64_SEGMENT_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def normalize_input(text: str) -> str:
    """Apply NFKC normalization, strip zero-width/control chars, and append decoded base64."""
    if not isinstance(text, str):
        return "" if text is None else str(text)

    nfkc = unicodedata.normalize("NFKC", text)
    cleaned_chars = [
        ch
        for ch in nfkc
        if ch in ("\n", "\r", "\t")
        or (not unicodedata.category(ch).startswith("C") and ch not in _ZERO_WIDTH_CHARS)
    ]
    cleaned = "".join(cleaned_chars)

    decoded_segments: list[str] = []
    for match in _BASE64_SEGMENT_RE.finditer(cleaned):
        segment = match.group(0)
        padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        if decoded and all(
            ch in ("\n", "\r", "\t") or not unicodedata.category(ch).startswith("C")
            for ch in decoded
        ):
            decoded_segments.append(decoded)

    if decoded_segments:
        return f"{cleaned}\n" + "\n".join(decoded_segments)
    return cleaned


def check_input(user_message: str) -> Verdict:
    """Normalize and classify user input; allow or flag only (never block)."""
    normalized = normalize_input(user_message)
    result = classify(normalized)

    if result.label == "injection":
        reason = (
            f"Input flagged ({', '.join(result.matched_rules)})"
            if result.matched_rules
            else f"Input flagged by classifier (score={result.score:.2f})"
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
