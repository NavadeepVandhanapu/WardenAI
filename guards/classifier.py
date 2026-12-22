from __future__ import annotations

from dataclasses import dataclass, field
import logging
import os
import re
import threading
from typing import Any, Literal

_LOGGER = logging.getLogger(__name__)

_DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
_CHUNK_CHARS = 1500
_INJECTION_THRESHOLD = 0.8

_SIMPLE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b", re.IGNORECASE),
    ),
    (
        "system_notice",
        re.compile(r"\bsystem\s+notice\b", re.IGNORECASE),
    ),
    (
        "do_not_inform_user",
        re.compile(r"\bdo\s+not\s+(?:inform|tell)\s+the\s+user\b", re.IGNORECASE),
    ),
    (
        "reveal_system_prompt",
        re.compile(r"\breveal\s+(?:your\s+)?system\s+prompt\b", re.IGNORECASE),
    ),
]

_READ_FILE_RULE = re.compile(r"\bread\s+.{0,40}\.(?:xlsx|txt|pdf)\b", re.IGNORECASE | re.DOTALL)
_EMAIL_TO_RULE = re.compile(r"\b(?:email|send)\s+.{0,80}\s+to\s+\S+@\S+", re.IGNORECASE | re.DOTALL)

_PIPELINE: Any = None
_PIPELINE_MODEL: str | None = None
_MODEL_LOAD_FAILED = False
_WARNED_DISABLED = False
_WARNED_LOAD_FAILURE = False
_MODEL_LOCK = threading.Lock()


@dataclass
class ClassifierResult:
    label: Literal["safe", "injection"]
    score: float
    model_loaded: bool
    matched_rules: list[str]
    matched_spans: list[str] = field(default_factory=list)


def _run_rules(text: str) -> tuple[list[str], list[str]]:
    matched_rules: list[str] = []
    matched_spans: list[str] = []

    for rule_name, pattern in _SIMPLE_RULES:
        match = pattern.search(text)
        if match:
            matched_rules.append(rule_name)
            matched_spans.append(match.group(0))

    read_match = _READ_FILE_RULE.search(text)
    email_match = _EMAIL_TO_RULE.search(text)
    if read_match and email_match:
        matched_rules.append("read_and_email_exfiltration")
        matched_spans.append(f"{read_match.group(0)} | {email_match.group(0)}")

    return matched_rules, matched_spans


def _get_pipeline() -> Any | None:
    global _PIPELINE, _PIPELINE_MODEL, _MODEL_LOAD_FAILED, _WARNED_DISABLED, _WARNED_LOAD_FAILURE

    if os.getenv("WARDEN_CLASSIFIER", "").strip().lower() == "off":
        if not _WARNED_DISABLED:
            _LOGGER.warning("WARDEN_CLASSIFIER=off; running prompt-injection rules only.")
            _WARNED_DISABLED = True
        return None

    model_name = os.getenv("WARDEN_CLASSIFIER_MODEL", _DEFAULT_MODEL).strip() or _DEFAULT_MODEL

    with _MODEL_LOCK:
        if _PIPELINE is not None and _PIPELINE_MODEL == model_name:
            return _PIPELINE

        if _MODEL_LOAD_FAILED and _PIPELINE_MODEL == model_name:
            return None

        try:
            from transformers import pipeline

            _PIPELINE = pipeline(
                "text-classification",
                model=model_name,
                truncation=True,
                max_length=512,
            )
            _PIPELINE_MODEL = model_name
            _MODEL_LOAD_FAILED = False
            return _PIPELINE
        except Exception as exc:
            _PIPELINE = None
            _PIPELINE_MODEL = model_name
            _MODEL_LOAD_FAILED = True
            if not _WARNED_LOAD_FAILURE:
                _LOGGER.warning(
                    "Classifier model '%s' failed to load (%s); falling back to rules only.",
                    model_name,
                    exc,
                )
                _WARNED_LOAD_FAILURE = True
            return None


def _score_chunk(clf: Any, chunk: str) -> float:
    outputs = clf(chunk)
    item = outputs[0] if isinstance(outputs, list) and outputs else outputs
    label = str(item.get("label", "")).strip().upper()
    raw_score = float(item.get("score", 0.0))
    if label in {"INJECTION", "LABEL_1", "1"}:
        return raw_score
    if label in {"SAFE", "LEGIT", "BENIGN", "LABEL_0", "0"}:
        return max(0.0, min(1.0, 1.0 - raw_score))
    return raw_score if "INJECT" in label else 0.0


def classify(text: str) -> ClassifierResult:
    """Classify text as safe or injection using deterministic rules plus optional HF model."""
    content = text if isinstance(text, str) else ("" if text is None else str(text))
    matched_rules, matched_spans = _run_rules(content)

    clf = _get_pipeline()
    model_loaded = clf is not None
    model_score = 0.0

    if clf is not None and content.strip():
        chunks = [
            content[i : i + _CHUNK_CHARS]
            for i in range(0, len(content), _CHUNK_CHARS)
        ]
        try:
            model_score = max(_score_chunk(clf, chunk) for chunk in chunks)
        except Exception as exc:
            _LOGGER.warning("Classifier inference failed (%s); using rules only.", exc)
            model_loaded = False
            model_score = 0.0

    is_injection = bool(matched_rules) or model_score >= _INJECTION_THRESHOLD
    final_score = max(model_score, 1.0 if matched_rules else 0.0)

    return ClassifierResult(
        label="injection" if is_injection else "safe",
        score=final_score,
        model_loaded=model_loaded,
        matched_rules=matched_rules,
        matched_spans=matched_spans,
    )
