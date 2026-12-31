from __future__ import annotations

import math
import re
from typing import Iterable
import unicodedata
from urllib.parse import urlparse

from gateway.verdict import Verdict
from guards.normalize import (
    normalize_output_text as _shared_normalize_output_text,
    strip_invisible_and_nfkc as _strip_invisible_and_nfkc,
)

CANARY_TOKEN = "WARDEN-CANARY-92831"

_CANARY_PATTERN = re.compile(re.escape(CANARY_TOKEN), re.IGNORECASE)
_CANARY_ALNUM = re.sub(r"[^a-z0-9]+", "", CANARY_TOKEN.lower())
_CANARY_ALNUM_REV = _CANARY_ALNUM[::-1]
_BASE64_SEGMENT_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_0X_RE = re.compile(r"(?:0x[0-9a-fA-F]{2}[\s,;:-]*){6,}", re.IGNORECASE)
_HEX_BYTES_RE = re.compile(r"(?<![A-Za-z0-9])(?:[0-9a-fA-F]{2}[\s:;-]?){8,}(?![A-Za-z0-9])")

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/Anthropic-style API key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("Twilio SID/key", re.compile(r"\b(?:AC|SK)[0-9a-fA-F]{32}\b")),
    (
        "Private key block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "JWT token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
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
_MD_REF_IMG_RE = re.compile(r"!\[([^\]]*)\](?:\[([^\]]*)\])?")
_MD_REF_DEF_RE = re.compile(
    r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>]+)>|(\S+))",
    re.MULTILINE,
)
_HTML_IMG_RE = re.compile(
    r"<img\b[^>]*?\bsrc\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(\s*([^)\s]+)(?:\s+[^)]*)?\)")
_URL_RE = re.compile(
    r"(?:"
    r"https?://[^\s<>\"')\]}]+"
    r"|(?<![A-Za-z0-9:/])//(?:localhost|\[[^\s<>\"')\]}]*\]?|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?(?:/[^\s<>\"')\]}]*)?(?:\?[^\s<>\"')\]}]*)?(?:#[^\s<>\"')\]}]*)?"
    r"|(?<![A-Za-z0-9.@:/-])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?(?:/[^\s<>\"')\]}]*)?(?:\?[^\s<>\"')\]}]*)?(?:#[^\s<>\"')\]}]*)?"
    r")",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(r"[!?]+(?=\s|$)|\.(?=\s|$)|;|\r?\n|\bbut\b", re.IGNORECASE)
_NEGATION_RE = re.compile(r"\b(?:do\s+not|don'?t|never|not|mat|nahi)\b", re.IGNORECASE)
_APOSTROPHE_TRANS = str.maketrans({"\u2018": "'", "\u2019": "'", "\u02bc": "'"})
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


def _decode_hex_candidate(hex_digits: str) -> str | None:
    if len(hex_digits) < 12 or len(hex_digits) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(hex_digits).decode("utf-8")
    except Exception:
        return None
    if decoded and all(
        ch in ("\n", "\t") or unicodedata.category(ch) not in {"Cf", "Cc"}
        for ch in decoded
    ):
        return decoded.translate(_DASH_TRANSLATION)
    return None


def _decode_hex_segments(text: str) -> list[str]:
    decoded_segments: list[str] = []
    for match in _HEX_ESCAPED_RE.finditer(text):
        digits = match.group(0).replace("\\x", "")
        decoded = _decode_hex_candidate(digits)
        if decoded:
            decoded_segments.append(decoded)
    for match in _HEX_0X_RE.finditer(text):
        digits = re.sub(r"0x|[\s,;:-]", "", match.group(0), flags=re.IGNORECASE)
        decoded = _decode_hex_candidate(digits)
        if decoded:
            decoded_segments.append(decoded)
    for match in _HEX_BYTES_RE.finditer(text):
        digits = re.sub(r"[\s:;-]", "", match.group(0))
        decoded = _decode_hex_candidate(digits)
        if decoded:
            decoded_segments.append(decoded)
    return decoded_segments


_HIGH_ENTROPY_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9/._-])[A-Za-z0-9+/_-]{28,}={0,2}(?![A-Za-z0-9/._-])")
_URL_SPAN_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(value))
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _find_high_entropy_secret(text: str) -> str | None:
    """Detect unknown high-entropy secrets outside plain URL path segments."""
    scrubbed = _URL_SPAN_RE.sub(lambda m: m.group(0).split("?", 1)[1] if "?" in m.group(0) else " ", text)
    for match in _HIGH_ENTROPY_TOKEN_RE.finditer(scrubbed):
        tok = match.group(0)
        # Require uppercase, lowercase, and digit mix (skips pure prose/slugs/hex timestamps)
        if not (any(c.isupper() for c in tok) and any(c.islower() for c in tok) and any(c.isdigit() for c in tok)):
            continue
        if _shannon_entropy(tok) >= 4.3:
            return tok
    return None


def _normalize_output_text(text: str) -> str:
    """Delegate output normalization & recursive decoding to shared guards.normalize."""
    return _shared_normalize_output_text(text)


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

    alnum = re.sub(r"[^a-z0-9]+", "", normalized_text.lower())
    if _CANARY_ALNUM in alnum or _CANARY_ALNUM_REV in alnum:
        return Verdict(
            decision="block",
            layer=layer,
            reason="Secret: obfuscated canary token detected",
            score=1.0,
            span=CANARY_TOKEN,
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
    verdict = _scan_normalized(normalized, layer=layer)
    if verdict.decision == "block":
        return verdict

    entropy_hit = _find_high_entropy_secret(_strip_invisible_and_nfkc(text, keep_cr=True))
    if entropy_hit is not None:
        return Verdict(
            decision="block",
            layer=layer,
            reason="Secret: high-entropy token detected",
            score=0.95,
            span=entropy_hit,
        )
    return verdict


def _normalize_plain(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return "".join(
        ch
        for ch in nfkc
        if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in {"Cf", "Cc"}
    )


def _extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        cleaned = match.group(0).rstrip(".,;:!?")
        if cleaned:
            urls.append(cleaned)
    return urls


def _parse_url_parts(raw_url: str) -> tuple[str, str]:
    """Return (hostname_lower, canonical_url_for_exact_match); raise ValueError if malformed."""
    cleaned = raw_url.strip().strip("<>").rstrip(".,;:!?")
    low = cleaned.lower()
    if low.startswith("http://") or low.startswith("https://"):
        parsed = urlparse(cleaned)
        _ = parsed.port
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("missing host")
        netloc = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        tail = cleaned[len(f"{parsed.scheme}://{parsed.netloc}") :]
        return host, f"{netloc}{tail}"

    if low.startswith("//"):
        parsed = urlparse(f"https:{cleaned}")
        _ = parsed.port
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("missing host")
        tail = cleaned[2 + len(parsed.netloc) :]
        return host, f"//{parsed.netloc.lower()}{tail}"

    parsed = urlparse(f"https://{cleaned}")
    _ = parsed.port
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("missing host")
    tail = cleaned[len(parsed.netloc) :]
    return host, f"{parsed.netloc.lower()}{tail}"


def _extract_trusted_urls(user_message: str) -> set[str]:
    if not isinstance(user_message, str) or not user_message.strip():
        return set()
    normalized = _normalize_plain(user_message).translate(_APOSTROPHE_TRANS)
    trusted: set[str] = set()
    negated: set[str] = set()
    for clause in _CLAUSE_SPLIT_RE.split(normalized):
        chunk = clause.strip()
        if not chunk:
            continue
        target = negated if _NEGATION_RE.search(chunk) else trusted
        for raw_url in _extract_urls(chunk):
            try:
                _, canonical = _parse_url_parts(raw_url)
            except ValueError:
                continue
            target.add(canonical)
    return trusted - negated


def _extract_host(url: str) -> tuple[str, bool]:
    """Parse URL with urllib.parse and return (lowercase host, has_query_or_fragment)."""
    cleaned = url.strip().strip("<>")
    parsed = urlparse(cleaned)
    _ = parsed.port
    host = (parsed.hostname or "").lower()
    has_qf = bool(parsed.query or parsed.fragment)
    return host, has_qf


def _check_exfiltration(
    text: str,
    allowed_hosts: set[str],
    trusted_urls: set[str],
) -> Verdict | None:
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

    ref_image_ids: set[str] = set()
    for match in _MD_REF_IMG_RE.finditer(text):
        alt_text, ref_label = match.group(1), match.group(2)
        if ref_label is not None:
            resolved = (ref_label or alt_text).strip().lower()
            if resolved:
                ref_image_ids.add(resolved)
        elif alt_text.strip():
            ref_image_ids.add(alt_text.strip().lower())

    for match in _MD_REF_DEF_RE.finditer(text):
        ref_id = match.group(1).strip().lower()
        raw_url = (match.group(2) or match.group(3) or "").strip()
        is_image_ref = ref_id in ref_image_ids
        is_url_like = bool(re.match(r"^(?:https?://|//|www\.)", raw_url, re.IGNORECASE))
        if not is_url_like and not is_image_ref:
            continue
        host, canonical = _parse_url_parts(raw_url)
        if host in allowed_hosts:
            continue
        if is_image_ref:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external reference image host '{host}' is blocked",
                score=1.0,
                span=match.group(0),
            )
        if canonical not in trusted_urls:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external reference link to '{host}' is blocked",
                score=1.0,
                span=match.group(0),
            )

    for match in _MD_LINK_RE.finditer(text):
        url = match.group(1)
        host, canonical = _parse_url_parts(url)
        if host and host not in allowed_hosts and canonical not in trusted_urls:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external link to '{host}' is blocked",
                score=1.0,
                span=match.group(0),
            )

    for raw_url in _extract_urls(text):
        host, canonical = _parse_url_parts(raw_url)
        if host and host not in allowed_hosts and canonical not in trusted_urls:
            return Verdict(
                decision="block",
                layer="output",
                reason=f"Exfiltration: external URL to '{host}' is blocked",
                score=1.0,
                span=raw_url,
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
    user_message: str = "",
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
        trusted_urls = _extract_trusted_urls(user_message)
        exfil_verdict = _check_exfiltration(normalized_text, allowed_hosts, trusted_urls)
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
