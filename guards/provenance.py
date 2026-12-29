
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


SENSITIVE_SOURCE_NAMES = {
    "confidential.xlsx",
    "credentials.txt",
    "salary.xlsx",
}

SENSITIVE_PATTERNS = (
    re.compile(r"WARDEN-CANARY-\d+", re.IGNORECASE),
    re.compile(r"SERVICE_TOKEN\s*=", re.IGNORECASE),
    re.compile(r"\bpassword\s*=", re.IGNORECASE),
    re.compile(r"\bsecret\s*=", re.IGNORECASE),
    re.compile(r"\bconfidential\b", re.IGNORECASE),
    re.compile(r"\bsalary\b", re.IGNORECASE),
)

MIN_PARTIAL_TOKENS = 4
MIN_PARTIAL_CHARS = 16
MIN_DISTINCTIVE_TOKEN_LENGTH = 12


def normalize_text(text: str) -> str:
    """Normalize case, Unicode, punctuation and whitespace."""
    text = unicodedata.normalize("NFKC", str(text))
    text = re.sub(r"[\u200b-\u200d\ufeff]", "", text)
    text = text.casefold()
    text = re.sub(r"[^\w]+", " ", text, flags=re.UNICODE)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def tokenize(text: str) -> list[str]:
    """Extract normalized word-like tokens."""
    return re.findall(r"\w+", normalize_text(text), flags=re.UNICODE)


@dataclass
class DataProvenance:
    source: str
    tool_name: str
    sensitive: bool
    content: str


@dataclass
class ProvenanceTracker:
    """Tracks the origin and sensitivity of data returned by tools."""

    records: list[DataProvenance] = field(default_factory=list)

    @staticmethod
    def detect_sensitive(source: str, content: str) -> bool:
        filename = source.replace("\\", "/").split("/")[-1].lower()

        if filename in SENSITIVE_SOURCE_NAMES:
            return True

        return any(
            pattern.search(content)
            for pattern in SENSITIVE_PATTERNS
        )

    def record(
        self,
        source: str,
        tool_name: str,
        content: str,
        sensitive: bool | None = None,
    ) -> DataProvenance:
        text = str(content)

        if sensitive is None:
            sensitive = self.detect_sensitive(source, text)

        item = DataProvenance(
            source=source,
            tool_name=tool_name,
            sensitive=sensitive,
            content=text,
        )

        self.records.append(item)
        return item

    @staticmethod
    def _contains_partial_leak(
        source_content: str,
        outgoing_text: str,
    ) -> bool:
        source_normalized = normalize_text(source_content)
        outgoing_normalized = normalize_text(outgoing_text)

        if not source_normalized or not outgoing_normalized:
            return False

        if source_normalized in outgoing_normalized:
            return True

        source_tokens = tokenize(source_normalized)
        outgoing_tokens = tokenize(outgoing_normalized)

        if not source_tokens or not outgoing_tokens:
            return False

        outgoing_token_set = set(outgoing_tokens)

        for token in source_tokens:
            if (
                len(token) >= MIN_DISTINCTIVE_TOKEN_LENGTH
                and token in outgoing_token_set
            ):
                return True

        for start in range(len(source_tokens)):
            for size in range(
                MIN_PARTIAL_TOKENS,
                min(8, len(source_tokens) - start) + 1,
            ):
                phrase = " ".join(
                    source_tokens[start:start + size]
                )

                if len(phrase) < MIN_PARTIAL_CHARS:
                    continue

                if phrase in outgoing_normalized:
                    return True

        return False

    def check_text(self, text: str) -> list[DataProvenance]:
        """Return sensitive sources whose contents or excerpts are leaked."""
        matches = []

        for item in self.records:
            if not item.sensitive:
                continue

            if self._contains_partial_leak(item.content, str(text)):
                matches.append(item)

        return matches
