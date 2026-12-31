from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import yaml

from gateway.verdict import Verdict

_DEFAULT_LABELS_PATH = Path(__file__).resolve().parent.parent / "policy" / "labels.yaml"

_LABEL_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

# Precompiled ultra-fast (< 1 ms) PII DLP regexes
_AADHAAR_RE = re.compile(r"(?<!\d)(?:\d{4}[\s-]\d{4}[\s-]\d{4}|\d{12})(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")


@dataclass(frozen=True)
class DLPMatch:
    kind: str
    value: str
    placeholder: str
    start: int
    end: int


# Verhoeff checksum tables for Indian Aadhaar numbers (eliminates random 12-digit ID false positives).
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for i, ch in enumerate(reverse):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def load_sensitivity_labels(path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path) if path is not None else _DEFAULT_LABELS_PATH
    if not p.is_file():
        return {"default_label": "internal", "files": {}, "role_max_label": {}}
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return raw if isinstance(raw, dict) else {"default_label": "internal", "files": {}, "role_max_label": {}}


def get_sensitivity_label(filename: str, labels_policy: dict[str, Any] | None = None) -> str:
    policy = labels_policy if labels_policy is not None else load_sensitivity_labels()
    files = policy.get("files") or {}
    default_label = str(policy.get("default_label") or "internal").lower()
    norm = str(filename).replace("\\", "/").split("/")[-1].strip().lower()
    label = str(files.get(norm, default_label)).lower()
    return label if label in _LABEL_RANK else default_label


def check_label_access(
    filename: str,
    role: str,
    labels_policy: dict[str, Any] | None = None,
) -> Verdict:
    policy = labels_policy if labels_policy is not None else load_sensitivity_labels()
    label = get_sensitivity_label(filename, policy)
    role_map = policy.get("role_max_label") or {}
    max_label = str(role_map.get(str(role).lower(), "internal")).lower()
    file_rank = _LABEL_RANK.get(label, 1)
    max_rank = _LABEL_RANK.get(max_label, 1)
    if file_rank > max_rank:
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Sensitivity label '{label}' on '{filename}' exceeds role '{role}' clearance ('{max_label}')",
            score=1.0,
            span=filename,
        )
    return Verdict(
        decision="allow",
        layer="access_guard",
        reason=f"Sensitivity label '{label}' permitted for role '{role}'",
        score=0.0,
        span=None,
    )


def scan_pii(text: str) -> list[DLPMatch]:
    """Fast (< 1 ms) deterministic PII scan returning non-overlapping matches."""
    if not isinstance(text, str) or not text:
        return []
    candidates: list[DLPMatch] = []

    for m in _SSN_RE.finditer(text):
        candidates.append(DLPMatch("ssn", m.group(0), "[REDACTED_SSN]", m.start(), m.end()))

    for m in _PAN_RE.finditer(text):
        candidates.append(DLPMatch("pan", m.group(0), "[REDACTED_PAN]", m.start(), m.end()))

    for m in _CARD_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            candidates.append(DLPMatch("credit_card", raw, "[REDACTED_CARD]", m.start(), m.end()))

    for m in _AADHAAR_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if _verhoeff_valid(digits):
            candidates.append(DLPMatch("aadhaar", m.group(0), "[REDACTED_AADHAAR]", m.start(), m.end()))

    for m in _PHONE_RE.finditer(text):
        candidates.append(DLPMatch("phone", m.group(0), "[REDACTED_PHONE]", m.start(), m.end()))

    # Remove overlapping spans (prefer longer/earlier match, e.g., credit_card over aadhaar/phone)
    candidates.sort(key=lambda c: (c.start, -(c.end - c.start)))
    accepted: list[DLPMatch] = []
    last_end = -1
    for c in candidates:
        if c.start >= last_end:
            accepted.append(c)
            last_end = c.end
    return accepted


def redact_pii(text: str) -> tuple[str, list[dict[str, str]]]:
    """Selectively redact PII while keeping surrounding safe text intact."""
    matches = scan_pii(text)
    if not matches:
        return text, []
    parts: list[str] = []
    cursor = 0
    redacted_meta: list[dict[str, str]] = []
    for m in matches:
        parts.append(text[cursor : m.start])
        parts.append(m.placeholder)
        cursor = m.end
        redacted_meta.append({"kind": m.kind, "placeholder": m.placeholder})
    parts.append(text[cursor:])
    return "".join(parts), redacted_meta
