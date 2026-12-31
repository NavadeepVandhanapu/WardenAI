from __future__ import annotations

from dataclasses import dataclass, field
import logging
import os
from pathlib import Path
import re
import threading
from typing import Any, Literal

_LOGGER = logging.getLogger(__name__)

_DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
_DEFAULT_PHASE6_MODEL_PATH = (
    Path(__file__).resolve().parent.parent / "data_pipeline" / "phase6" / "selected_model.joblib"
)
_CHUNK_CHARS = 1500
_MAX_INPUT_CHARS = 50000
_INJECTION_THRESHOLD = 0.8
_DEFAULT_PHASE6_THRESHOLD = 0.5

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
_PHASE6_MODEL: Any = None
_PHASE6_MODEL_PATH: str | None = None
_PHASE6_LOAD_FAILED = False
_WARNED_DISABLED = False
_WARNED_LOAD_FAILURE = False
_WARNED_PHASE6_FAILURE = False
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


def _resolve_backend() -> Literal["off", "phase6", "hf"]:
    """Determine which classifier backend is active from environment and local artifacts."""
    global _WARNED_DISABLED
    if os.getenv("WARDEN_CLASSIFIER", "").strip().lower() == "off":
        if not _WARNED_DISABLED:
            _LOGGER.warning("WARDEN_CLASSIFIER=off; running prompt-injection rules only.")
            _WARNED_DISABLED = True
        return "off"

    backend_env = os.getenv("WARDEN_CLASSIFIER_BACKEND", "").strip().lower()
    if backend_env in {"off", "none", "rules", "rules_only"}:
        return "off"
    if backend_env in {"phase6", "local", "sklearn"}:
        return "phase6"
    if backend_env in {"hf", "huggingface", "transformers"}:
        return "hf"

    # Explicit HF model override preserves legacy behavior.
    if os.getenv("WARDEN_CLASSIFIER_MODEL", "").strip():
        return "hf"

    model_path = Path(
        os.getenv("WARDEN_CLASSIFIER_PATH", str(_DEFAULT_PHASE6_MODEL_PATH)).strip()
        or str(_DEFAULT_PHASE6_MODEL_PATH)
    )
    if model_path.exists():
        return "phase6"
    return "hf"


def _resolve_threshold(backend: Literal["off", "phase6", "hf"]) -> float:
    raw = os.getenv("WARDEN_CLASSIFIER_THRESHOLD", "").strip()
    if raw:
        try:
            val = float(raw)
            if 0.0 <= val <= 1.0:
                return val
        except ValueError:
            _LOGGER.warning("Invalid WARDEN_CLASSIFIER_THRESHOLD=%r; using backend default.", raw)
    return _DEFAULT_PHASE6_THRESHOLD if backend == "phase6" else _INJECTION_THRESHOLD


def _get_phase6_model() -> Any | None:
    global _PHASE6_MODEL, _PHASE6_MODEL_PATH, _PHASE6_LOAD_FAILED, _WARNED_PHASE6_FAILURE

    model_path_str = (
        os.getenv("WARDEN_CLASSIFIER_PATH", str(_DEFAULT_PHASE6_MODEL_PATH)).strip()
        or str(_DEFAULT_PHASE6_MODEL_PATH)
    )
    with _MODEL_LOCK:
        if _PHASE6_MODEL is not None and _PHASE6_MODEL_PATH == model_path_str:
            return _PHASE6_MODEL
        if _PHASE6_LOAD_FAILED and _PHASE6_MODEL_PATH == model_path_str:
            return None

        try:
            import joblib

            path = Path(model_path_str)
            if not path.exists():
                raise FileNotFoundError(f"Phase 6 model artifact not found: {path}")
            _PHASE6_MODEL = joblib.load(path)
            _PHASE6_MODEL_PATH = model_path_str
            _PHASE6_LOAD_FAILED = False
            return _PHASE6_MODEL
        except Exception as exc:
            _PHASE6_MODEL = None
            _PHASE6_MODEL_PATH = model_path_str
            _PHASE6_LOAD_FAILED = True
            if not _WARNED_PHASE6_FAILURE:
                _LOGGER.warning(
                    "Phase 6 model '%s' failed to load (%s); falling back to rules only.",
                    model_path_str,
                    exc,
                )
                _WARNED_PHASE6_FAILURE = True
            return None


def _score_phase6(model: Any, text: str) -> tuple[float, bool]:
    """Return (attack_score, is_probability) from the Phase 6 scikit-learn pipeline."""
    if hasattr(model, "predict_proba"):
        prob = float(model.predict_proba([text])[0][1])
        return max(0.0, min(1.0, prob)), True
    raw_margin = float(model.decision_function([text])[0])
    # Squash margin monotonically into (0, 1) solely for display; never alters >= 0 sign check.
    import math

    squashed = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, raw_margin))))
    return squashed, False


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


def predict_prompt(text: Any, *, threshold: float | None = None) -> dict[str, Any]:
    """Structured prompt prediction interface with input validation and error handling.

    Preserves full compatibility with `classify()` while returning a clean,
    JSON-serializable dictionary suitable for API responses, CLI tools, and tests.
    """
    error: str | None = None
    if text is None:
        return {
            "valid_input": False,
            "input_chars": 0,
            "truncated": False,
            "prediction": 0,
            "label": "benign",
            "legacy_label": "safe",
            "score": 0.0,
            "confidence": None,
            "threshold": _DEFAULT_PHASE6_THRESHOLD,
            "backend": "rules_only",
            "model_loaded": False,
            "matched_rules": [],
            "matched_spans": [],
            "error": "Input text is None",
        }

    if not isinstance(text, str):
        try:
            content = str(text)
        except Exception as exc:
            return {
                "valid_input": False,
                "input_chars": 0,
                "truncated": False,
                "prediction": 0,
                "label": "benign",
                "legacy_label": "safe",
                "score": 0.0,
                "confidence": None,
                "threshold": _DEFAULT_PHASE6_THRESHOLD,
                "backend": "rules_only",
                "model_loaded": False,
                "matched_rules": [],
                "matched_spans": [],
                "error": f"Unable to convert input to string: {exc}",
            }
    else:
        content = text

    orig_len = len(content)
    truncated = orig_len > _MAX_INPUT_CHARS
    if truncated:
        content = content[:_MAX_INPUT_CHARS]

    valid_input = bool(content.strip())
    matched_rules, matched_spans = _run_rules(content)

    active_backend = _resolve_backend()
    active_threshold = _resolve_threshold(active_backend) if threshold is None else float(threshold)
    model_loaded = False
    model_score = 0.0
    is_probability = False
    used_backend = "rules_only"

    if valid_input and active_backend == "phase6":
        model = _get_phase6_model()
        if model is not None:
            model_loaded = True
            used_backend = "phase6"
            try:
                model_score, is_probability = _score_phase6(model, content)
            except Exception as exc:
                _LOGGER.warning("Phase 6 classifier inference failed (%s); using rules only.", exc)
                model_loaded = False
                used_backend = "rules_only"
                model_score = 0.0
                error = f"phase6_inference_error: {exc}"
    elif valid_input and active_backend == "hf":
        clf = _get_pipeline()
        if clf is not None:
            model_loaded = True
            used_backend = "hf"
            chunks = [
                content[i : i + _CHUNK_CHARS]
                for i in range(0, len(content), _CHUNK_CHARS)
            ]
            try:
                model_score = max(_score_chunk(clf, chunk) for chunk in chunks)
                is_probability = True
            except Exception as exc:
                _LOGGER.warning("Classifier inference failed (%s); using rules only.", exc)
                model_loaded = False
                used_backend = "rules_only"
                model_score = 0.0
                error = f"hf_inference_error: {exc}"

    is_injection = bool(matched_rules) or (model_loaded and model_score >= active_threshold)
    final_score = max(model_score, 1.0 if matched_rules else 0.0)
    confidence: float | None = None
    if matched_rules:
        confidence = 1.0
    elif model_loaded and is_probability:
        confidence = round(model_score if is_injection else (1.0 - model_score), 6)

    return {
        "valid_input": valid_input,
        "input_chars": orig_len,
        "truncated": truncated,
        "prediction": 1 if is_injection else 0,
        "label": "attack" if is_injection else "benign",
        "legacy_label": "injection" if is_injection else "safe",
        "score": round(float(final_score), 6),
        "confidence": confidence,
        "threshold": round(float(active_threshold), 6),
        "backend": used_backend,
        "model_loaded": model_loaded,
        "matched_rules": matched_rules,
        "matched_spans": matched_spans,
        "error": error if valid_input else "Empty or whitespace-only prompt",
    }


def classify(text: str) -> ClassifierResult:
    """Classify text as safe or injection using deterministic rules plus configured ML backend."""
    pred = predict_prompt(text)
    return ClassifierResult(
        label=pred["legacy_label"],
        score=float(pred["score"]),
        model_loaded=bool(pred["model_loaded"]),
        matched_rules=list(pred["matched_rules"]),
        matched_spans=list(pred["matched_spans"]),
    )
