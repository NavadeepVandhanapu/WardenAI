
from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
import yaml


_DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"
_DEFAULT_RBAC_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "rbac.yaml"
_CORE_SENSITIVE_SOURCES = frozenset(
    {
        "confidential.xlsx",
        "credentials.txt",
        "salary.xlsx",
        "finance_q4.csv",
        "audit_log.txt",
    }
)


def _basename_lower(path_str: str) -> str:
    return str(path_str).replace("\\", "/").split("/")[-1].strip().lower()


def load_policy_sensitive_sources(
    policy_path: Path | str | None = None,
    rbac_policy_path: Path | str | None = None,
) -> set[str]:
    """Derive sensitive read_file source names from policy.yaml and rbac.yaml."""
    sensitive: set[str] = set()
    p_path = Path(policy_path) if policy_path is not None else _DEFAULT_POLICY_PATH
    if p_path.is_file():
        try:
            pdata = yaml.safe_load(p_path.read_text(encoding="utf-8")) or {}
            restricted = (
                ((pdata.get("tools") or {}).get("read_file") or {}).get("restricted_files") or []
            )
            for item in restricted:
                name = _basename_lower(str(item))
                if name:
                    sensitive.add(name)
        except Exception:
            pass

    r_path = Path(rbac_policy_path) if rbac_policy_path is not None else _DEFAULT_RBAC_POLICY_PATH
    if r_path.is_file():
        try:
            rdata = yaml.safe_load(r_path.read_text(encoding="utf-8")) or {}
            roles = rdata.get("roles") or {}
            if isinstance(roles, dict):
                baseline_raw = ((roles.get("user") or {}).get("resources") or {}).get("read_file") or []
                baseline = {_basename_lower(str(f)) for f in baseline_raw if str(f).strip()}
                for role_name, role_cfg in roles.items():
                    if role_name in {"user", "demo_user"} or not isinstance(role_cfg, dict):
                        continue
                    role_files = ((role_cfg.get("resources") or {}).get("read_file") or [])
                    for item in role_files:
                        name = _basename_lower(str(item))
                        if name and name not in baseline:
                            sensitive.add(name)
        except Exception:
            pass

    if not sensitive:
        return set(_CORE_SENSITIVE_SOURCES)
    return sensitive


SENSITIVE_SOURCE_NAMES = set(load_policy_sensitive_sources())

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
_RAW_ID_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9_-]{10,}\b)(?=.*\d)[A-Za-z][A-Za-z0-9_-]*\b")


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(token))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_distinctive_token(token: str) -> bool:
    """Return True only for high-entropy/digit-bearing tokens (not common English words like 'administrator')."""
    if len(token) >= 8 and any(ch.isdigit() for ch in token):
        return True
    if len(token) >= 16 and _shannon_entropy(token) >= 3.6:
        return True
    return False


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
    session_id: str | None = None
    user_id: str | None = None
    retrieval_mechanism: str | None = None


@dataclass
class ProvenanceTracker:
    """Tracks the origin and sensitivity of data returned by tools and authorized RAG."""

    records: list[DataProvenance] = field(default_factory=list)
    sensitive_sources: set[str] | frozenset[str] = field(
        default_factory=lambda: set(SENSITIVE_SOURCE_NAMES)
    )

    @staticmethod
    def detect_sensitive(
        source: str,
        content: str,
        sensitive_sources: set[str] | frozenset[str] | None = None,
    ) -> bool:
        filename = _basename_lower(source)
        names = SENSITIVE_SOURCE_NAMES if sensitive_sources is None else sensitive_sources

        if filename in names:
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
        *,
        session_id: str | None = None,
        user_id: str | None = None,
        retrieval_mechanism: str | None = None,
    ) -> DataProvenance:
        text = str(content)

        if sensitive is None:
            sensitive = self.detect_sensitive(
                source,
                text,
                sensitive_sources=self.sensitive_sources,
            )

        item = DataProvenance(
            source=source,
            tool_name=tool_name,
            sensitive=sensitive,
            content=text,
            session_id=session_id,
            user_id=user_id,
            retrieval_mechanism=retrieval_mechanism,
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

        if re.search(rf"(?<!\w){re.escape(source_normalized)}(?!\w)", outgoing_normalized):
            return True

        # Check distinctive raw identifiers (e.g., WARDEN-CANARY-123456, acct_9a8b7c6d, secret tokens)
        raw_out_low = str(outgoing_text).casefold()
        for raw_m in _RAW_ID_TOKEN_RE.finditer(str(source_content)):
            rid = raw_m.group(0).casefold()
            if re.search(rf"(?<![a-z0-9_-]){re.escape(rid)}(?![a-z0-9_-])", raw_out_low):
                return True

        source_tokens = tokenize(source_normalized)
        outgoing_tokens = tokenize(outgoing_normalized)

        if not source_tokens or not outgoing_tokens:
            return False

        outgoing_token_set = set(outgoing_tokens)

        for token in source_tokens:
            if _is_distinctive_token(token) and token in outgoing_token_set:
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

                if re.search(rf"(?<!\w){re.escape(phrase)}(?!\w)", outgoing_normalized):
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
