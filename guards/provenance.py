
from __future__ import annotations

import re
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

    def check_text(self, text: str) -> list[DataProvenance]:
        """Return sensitive sources whose contents appear in outgoing text."""
        outgoing = str(text).casefold()

        matches = []

        for item in self.records:
            if not item.sensitive:
                continue

            source_content = item.content.casefold().strip()

            if source_content and source_content in outgoing:
                matches.append(item)

        return matches
