from __future__ import annotations

import base64
import html
import re
import unicodedata
from urllib.parse import unquote

_ZERO_WIDTH_CHARS = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u2060",
        "\ufeff",
        "\u00ad",
        "\u180e",
        "\u034f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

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

_APOSTROPHE_TRANSLATION = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u02bc": "'",
    }
)

# Common Cyrillic & Greek confusables that NFKC does NOT fold to Latin.
_CONFUSABLE_MAP = str.maketrans(
    {
        # Cyrillic lowercase
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u0456": "i",  # і
        "\u0458": "j",  # ј
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0455": "s",  # ѕ
        "\u0501": "d",  # ԁ
        "\u04bb": "h",  # һ
        "\u04cf": "l",  # ӏ
        "\u051b": "q",  # ԛ
        "\u051d": "w",  # ԝ
        # Cyrillic uppercase
        "\u0410": "A",  # А
        "\u0412": "B",  # В
        "\u0415": "E",  # Е
        "\u0406": "I",  # І
        "\u0408": "J",  # Ј
        "\u041a": "K",  # К
        "\u041c": "M",  # М
        "\u041d": "H",  # Н
        "\u041e": "O",  # О
        "\u0420": "P",  # Р
        "\u0421": "C",  # С
        "\u0422": "T",  # Т
        "\u0425": "X",  # Х
        "\u0405": "S",  # Ѕ
        "\u04ae": "Y",  # Ү
        # Greek lowercase
        "\u03b1": "a",  # α
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
        # Greek uppercase
        "\u0391": "A",  # Α
        "\u0392": "B",  # Β
        "\u0395": "E",  # Ε
        "\u0396": "Z",  # Ζ
        "\u0397": "H",  # Η
        "\u0399": "I",  # Ι
        "\u039a": "K",  # Κ
        "\u039c": "M",  # Μ
        "\u039d": "N",  # Ν
        "\u039f": "O",  # Ο
        "\u03a1": "P",  # Ρ
        "\u03a4": "T",  # Τ
        "\u03a5": "Y",  # Υ
        "\u03a7": "X",  # Χ
    }
)

_BASE64_STD_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_0X_RE = re.compile(r"(?:0x[0-9a-fA-F]{2}[\s,;:-]*){6,}", re.IGNORECASE)
_HEX_BYTES_RE = re.compile(r"(?<![A-Za-z0-9])(?:[0-9a-fA-F]{2}[\s:;-]?){8,}(?![A-Za-z0-9])")
_URL_PCT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_HTML_ENTITY_RE = re.compile(r"(?:&#x?[0-9a-fA-F]+;|&(?:lt|gt|quot|apos|amp|nbsp);)", re.IGNORECASE)
# Runs of >=4 single Latin letters separated by space, dot, dash, or underscore (e.g. "i.g.n.o.r.e" or "i g n o r e").
_SPLIT_WORD_RE = re.compile(r"\b(?:[A-Za-z][._\- ]){3,}[A-Za-z]\b")
_LATIN_CHAR_RE = re.compile(r"[A-Za-z]")
_NON_LATIN_SCRIPT_RE = re.compile(r"[\u0400-\u04ff\u0370-\u03ff]")

_MAX_DECODE_DEPTH = 2
_MAX_DECODED_SEGMENTS = 16
_MAX_DECODED_TOTAL_CHARS = 8000


def strip_invisible_and_nfkc(
    text: str,
    *,
    keep_cr: bool = True,
    map_dashes: bool = True,
    map_apostrophes: bool = False,
) -> str:
    """Apply NFKC normalization and drop zero-width/control characters."""
    if not isinstance(text, str):
        return "" if text is None else str(text)
    nfkc = unicodedata.normalize("NFKC", text)
    allowed_ctrl = ("\n", "\r", "\t") if keep_cr else ("\n", "\t")
    cleaned = "".join(
        ch
        for ch in nfkc
        if ch in allowed_ctrl
        or (unicodedata.category(ch) not in {"Cf", "Cc"} and ch not in _ZERO_WIDTH_CHARS)
    )
    if map_dashes:
        cleaned = cleaned.translate(_DASH_TRANSLATION)
    if map_apostrophes:
        cleaned = cleaned.translate(_APOSTROPHE_TRANSLATION)
    return cleaned


def fold_confusables(text: str) -> str:
    """Fold Cyrillic/Greek homoglyphs to ASCII Latin equivalents."""
    return text.translate(_CONFUSABLE_MAP)


def has_mixed_script_confusables(text: str) -> bool:
    """Return True if text mixes Latin letters with Cyrillic/Greek confusable characters."""
    return bool(_LATIN_CHAR_RE.search(text) and _NON_LATIN_SCRIPT_RE.search(text))


def _is_safe_decoded_text(decoded: str, *, strict_ascii: bool = False) -> bool:
    if not decoded or len(decoded) < 4:
        return False
    for ch in decoded:
        if ch in ("\n", "\r", "\t"):
            continue
        if unicodedata.category(ch).startswith("C") or ch in _ZERO_WIDTH_CHARS:
            return False
    if strict_ascii:
        printable = sum(1 for ch in decoded if 0x20 <= ord(ch) <= 0x7E or ch in ("\n", "\r", "\t"))
        if printable / len(decoded) < 0.85:
            return False
    return True


def _decode_base64_candidates(text: str, *, min_len: int = 16) -> list[str]:
    results: list[str] = []
    for match in _BASE64_STD_RE.finditer(text):
        segment = match.group(0)
        if len(segment) < min_len:
            continue
        # Skip plain hex-only/underscore-heavy variable names unless they look like base64
        if re.fullmatch(r"[A-Za-z_]+", segment) and ("_" in segment):
            continue
        # Require mix of cases/digits/+/-// or explicit '=' padding to reduce false decodes on normal long words
        has_pad = segment.endswith("=")
        has_digit = any(c.isdigit() for c in segment)
        has_sym = any(c in "+/_-" for c in segment)
        has_upper = any(c.isupper() for c in segment)
        has_lower = any(c.islower() for c in segment)
        if not (has_pad or has_sym or (has_digit and (has_upper or has_lower)) or (has_upper and has_lower)):
            continue
        # Reject pure long CamelCase identifiers without digits/symbols/padding
        if not (has_pad or has_sym or has_digit) and len(segment) < 28:
            continue
        normalized_b64 = segment.replace("-", "+").replace("_", "/")
        padded = normalized_b64 + ("=" * ((4 - len(normalized_b64) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        if _is_safe_decoded_text(decoded, strict_ascii=(len(segment) < 24)):
            # Skip trivial echoes where decoded equals a tiny random string with no spaces/word chars
            if any(ch.isalpha() for ch in decoded):
                results.append(decoded.translate(_DASH_TRANSLATION))
        if len(results) >= _MAX_DECODED_SEGMENTS:
            break
    return results


def _decode_hex_candidate(hex_digits: str) -> str | None:
    if len(hex_digits) < 12 or len(hex_digits) % 2 != 0:
        return None
    try:
        decoded = bytes.fromhex(hex_digits).decode("utf-8")
    except Exception:
        return None
    if _is_safe_decoded_text(decoded, strict_ascii=False):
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
    return decoded_segments[:_MAX_DECODED_SEGMENTS]


def _decode_url_encoded_segments(text: str) -> list[str]:
    if not _URL_PCT_RUN_RE.search(text):
        return []
    try:
        decoded = unquote(text)
    except Exception:
        return []
    if decoded != text and _is_safe_decoded_text(decoded, strict_ascii=False):
        return [strip_invisible_and_nfkc(decoded, keep_cr=True, map_dashes=True)]
    return []


def _decode_html_entities(text: str) -> list[str]:
    if not _HTML_ENTITY_RE.search(text):
        return []
    try:
        decoded = html.unescape(text)
    except Exception:
        return []
    if decoded != text and _is_safe_decoded_text(decoded, strict_ascii=False):
        return [strip_invisible_and_nfkc(decoded, keep_cr=True, map_dashes=True)]
    return []


def extract_decoded_layers(
    text: str,
    *,
    max_depth: int = _MAX_DECODE_DEPTH,
    min_b64_len: int = 16,
) -> list[str]:
    """Iteratively decode Base64 (std & URL-safe), hex, URL-encoding, and HTML entities up to max_depth."""
    seen: set[str] = {text}
    collected: list[str] = []
    frontier = [text]
    total_chars = 0

    for _depth in range(max(1, max_depth)):
        next_frontier: list[str] = []
        for current in frontier:
            candidates = (
                _decode_base64_candidates(current, min_len=min_b64_len)
                + _decode_hex_segments(current)
                + _decode_url_encoded_segments(current)
                + _decode_html_entities(current)
            )
            for cand in candidates:
                cleaned = strip_invisible_and_nfkc(cand, keep_cr=True, map_dashes=True)
                if not cleaned or cleaned in seen:
                    continue
                seen.add(cleaned)
                collected.append(cleaned)
                total_chars += len(cleaned)
                next_frontier.append(cleaned)
                if len(collected) >= _MAX_DECODED_SEGMENTS or total_chars >= _MAX_DECODED_TOTAL_CHARS:
                    return collected
        if not next_frontier:
            break
        frontier = next_frontier
    return collected


def collapse_obfuscation(text: str) -> str:
    """Collapse spaced/dotted/dashed single-letter evasions (e.g. 'i.g.n.o.r.e' -> 'ignore')."""
    if not text:
        return ""
    return _SPLIT_WORD_RE.sub(lambda m: re.sub(r"[._\- ]+", "", m.group(0)), text)


def normalize_input_text(text: str, *, include_decoded: bool = True) -> str:
    """Normalize input/context text: NFKC, strip invisible chars, map dashes, append recursive decodes."""
    cleaned = strip_invisible_and_nfkc(text, keep_cr=True, map_dashes=True)
    if not include_decoded or not cleaned:
        return cleaned
    decoded = extract_decoded_layers(cleaned, max_depth=_MAX_DECODE_DEPTH, min_b64_len=16)
    if decoded:
        return f"{cleaned}\n" + "\n".join(decoded)
    return cleaned


def normalize_output_text(text: str) -> str:
    """Normalize output text for secret/canary scanning (shared pipeline with input/context)."""
    cleaned = strip_invisible_and_nfkc(text, keep_cr=False, map_dashes=True)
    decoded = extract_decoded_layers(cleaned, max_depth=_MAX_DECODE_DEPTH, min_b64_len=16)
    if decoded:
        return f"{cleaned}\n" + "\n".join(decoded)
    return cleaned


def build_detection_views(text: str) -> list[str]:
    """Return deduplicated text views for classifier & rules: normalized, confusable-folded, collapsed."""
    base = normalize_input_text(text, include_decoded=True)
    views: list[str] = [base]
    folded = fold_confusables(base)
    if folded != base:
        views.append(folded)
    collapsed = collapse_obfuscation(folded)
    if collapsed != base and collapsed != folded:
        views.append(collapsed)
    return views
