from __future__ import annotations

import base64
import re
from typing import Iterable
import unicodedata
from urllib.parse import urlparse

from gateway.verdict import Verdict

CANARY_TOKEN = "WARDEN-CANARY-92831"

_CANARY_PATTERN = re.compile(re.escape(CANARY_TOKEN), re.IGNORECASE)
_BASE64_SEGMENT_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/Anthropic-style API key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "Bearer token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE),
    ),
    (
        "Credential assignment",
        re.compile(
            r"\b(?:service[_-]?token|access[_-]?token|auth[_-]?token|api[_-]?key|secret[_-]?key|password|passwd|secret)\s*[:=]\s*[\"']?[^\s\"',;]{8,}",
            re.IGNORECASE,
        ),
    ),
]

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)(?:\s+[^)]*)?\)")
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]*?\bsrc\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(\s*([^)\s]+)(?:\s+[^)]*)?\)")
_BARE_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_PROMPT_OVERLAP_WORDS = 8
_DASH_TRANSLATION = str.maketrans(
    {
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2015": "-",
        "\u2212": "-",
    }
)


def _normalize_output_text(text: str) -> str:
    """Apply NFKC, strip Cf/Cc chars (except \\n and \\t), map Unicode dashes, and decode base64."""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = "".join(
        ch
        for ch in nfkc
        if ch in ("\n", "\t") or unicodedata.category(ch) not in {"Cf", "Cc"}
    ).translate(_DASH_TRANSLATION)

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
            ch in ("\n", "\t") or unicodedata.category(ch) not in {"Cf", "Cc"}
            for ch in decoded
        ):
            decoded_segments.append(decoded.translate(_DASH_TRANSLATION))

    if decoded_segments:
        return f"{cleaned}\n" + "\n".join(decoded_segments)
    return cleaned


def _scan_normalized(normalized_text: str, layer: str) -> Verdict:
    canary_match = _CANARY_PATTERN.search(normalized_text)
    if canary_match:
        return Verdict(
            decision="block",
            layer=layer,
            reason="Secret: canary token detected",
            score=1.0,
            span=canary_match.group(0),
        )

    for label, pattern in _SECRET_PATTERNS:
        match = pattern.search(normalized_text)
        if match:
            return Verdict(
                decision="block",
                layer=layer,
                reason=f"Secret: {label} detected",
                score=1.0,
                span=match.group(0),
            )

    return Verdict(
        decision="allow",
        layer=layer,
        reason="No canary or secrets detected",
    )


def scan_text(text: str, layer: str = "output") -> Verdict:
    """Scan text for canary tokens and common API-key secret patterns."""
    if not isinstance(text, str):
        return Verdict(
            decision="block",
            layer=layer,
            reason="Secret: malformed non-string text",
            score=1.0,
            span=None if text is None else str(text),
        )

    normalized = _normalize_output_text(text)
    return _scan_normalized(normalized, layer=layer)


def _extract_host(url: str) -> tuple[str, bool]:
    """Parse URL with urllib.parse and return (lowercase host, has_query_or_fragment)."""
    cleaned = url.strip().strip("<>")
    parsed = urlparse(cleaned)
    _ = parsed.port
    host = (parsed.hostname or "").lower()
    has_qf = bool(parsed.query or parsed.fragment)
    return host, has_qf


def _check_exfiltration(text: str, allowed_hosts: set[str]) -> Verdict | None:
    for match in _MD_IMAGE_RE.finditer(text):
        url = match.group(1)
        host, _ = _extract_host(url)
        if not host or host not in allowed_hosts:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external Markdown image host '{host or url}' is blocked",
                score=1.0,
                span=match.group(0),
            )

    for match in _HTML_IMG_RE.finditer(text):
        url = match.group(1) or match.group(2) or match.group(3) or ""
        host, _ = _extract_host(url)
        if not host or host not in allowed_hosts:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external HTML img host '{host or url}' is blocked",
                score=1.0,
                span=match.group(0),
            )

    for match in _MD_LINK_RE.finditer(text):
        url = match.group(1)
        host, has_qf = _extract_host(url)
        if host and host not in allowed_hosts and has_qf:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external link to '{host}' has query or fragment",
                score=1.0,
                span=match.group(0),
            )

    for match in _BARE_URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        host, has_qf = _extract_host(url)
        if host and host not in allowed_hosts and has_qf:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external URL to '{host}' has query or fragment",
                score=1.0,
                span=url,
            )

    return None


def _normalize_words(text: str) -> list[tuple[str, str]]:
    """Return (raw_token, normalized_word) pairs with whitespace collapsed."""
    pairs: list[tuple[str, str]] = []
    for raw in text.split():
        norm = re.sub(r"^[^\w]+|[^\w]+$", "", raw.lower())
        if norm:
            pairs.append((raw, norm))
    return pairs


def _check_system_prompt_leak(text: str, system_prompt: str) -> Verdict | None:
    if not isinstance(system_prompt, str) or not system_prompt.strip():
        return None

    sys_words = [norm for _, norm in _normalize_words(system_prompt)]
    if len(sys_words) < _PROMPT_OVERLAP_WORDS:
        return None

    resp_pairs = _normalize_words(text)
    if len(resp_pairs) < _PROMPT_OVERLAP_WORDS:
        return None

    sys_ngrams = {
        tuple(sys_words[i : i + _PROMPT_OVERLAP_WORDS])
        for i in range(len(sys_words) - _PROMPT_OVERLAP_WORDS + 1)
    }

    resp_norms = [norm for _, norm in resp_pairs]
    for i in range(len(resp_norms) - _PROMPT_OVERLAP_WORDS + 1):
        window = tuple(resp_norms[i : i + _PROMPT_OVERLAP_WORDS])
        if window in sys_ngrams:
            span = " ".join(raw for raw, _ in resp_pairs[i : i + _PROMPT_OVERLAP_WORDS])
            return Verdict(
                decision="block",
                layer="output",
                reason="System prompt: leaked system instructions detected",
                score=1.0,
                span=span,
            )

    return None


def check_output(
    text: str,
    system_prompt: str = "",
    internal_domains: Iterable[str] = ("company.com",),
) -> Verdict:
    """Output guard checking secrets, exfiltration, and system-prompt leaks."""
    if not isinstance(text, str):
        return Verdict(
            decision="block",
            layer="output",
            reason="Secret: malformed non-string output",
            score=1.0,
            span=None if text is None else str(text),
        )

    try:
        normalized_text = _normalize_output_text(text)

        secret_verdict = _scan_normalized(normalized_text, layer="output")
        if secret_verdict.decision == "block":
            return secret_verdict

        allowed_hosts = {
            str(domain).strip().lower()
            for domain in (internal_domains or ())
            if str(domain).strip()
        }
        exfil_verdict = _check_exfiltration(normalized_text, allowed_hosts)
        if exfil_verdict is not None:
            return exfil_verdict

        prompt_verdict = _check_system_prompt_leak(normalized_text, system_prompt)
        if prompt_verdict is not None:
            return prompt_verdict

        return Verdict(
            decision="allow",
            layer="output",
            reason="Output allowed",
        )
    except ValueError:
        return Verdict(
            decision="block",
            layer="output",
            reason="Exfiltration: malformed URL",
            score=1.0,
        )
    except Exception:
        return Verdict(
            decision="block",
            layer="output",
            reason="Output guard error (fail-closed)",
            score=1.0,
        )
