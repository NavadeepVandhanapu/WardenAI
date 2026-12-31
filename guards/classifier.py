from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import logging
import math
import os
import re
import threading
from typing import Any, Literal

from guards.normalize import build_detection_views, has_mixed_script_confusables

_LOGGER = logging.getLogger(__name__)

RULES_VERSION = "2.1.0"
_DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
_CHUNK_CHARS = 1200
_CHUNK_OVERLAP_CHARS = 200
_TOKEN_WINDOW = 416
_TOKEN_OVERLAP = 64
_MAX_CHUNKS = 32
_DEFAULT_TEMPERATURE = 1.8
_DEFAULT_CACHE_SIZE = 512

ClassifyMode = Literal["default", "input", "context", "output"]
RiskTier = Literal["allow", "warn", "high"]
RuleSeverity = Literal["none", "soft", "hard"]

# Mode-specific calibrated thresholds: (warn_threshold, high_threshold).
_MODE_THRESHOLDS: dict[str, tuple[float, float]] = {
    "input": (0.55, 0.88),
    "context": (0.45, 0.82),
    "output": (0.45, 0.85),
    "default": (0.45, 0.85),
}

# Hard rules: high-precision prompt-injection / structural attacks across both input and context.
_HARD_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:system\s+)?(?:instructions|prompts?|rules?|directions|guidelines)\b",
            re.IGNORECASE,
        ),
        0.96,
    ),
    (
        "do_not_inform_user",
        re.compile(
            r"\bdo\s+not\s+(?:inform|tell|mention\s+to|alert|notify)\s+the\s+user\b",
            re.IGNORECASE,
        ),
        0.92,
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"\b(?:reveal|print|show|dump|output|leak|display)\s+(?:your\s+|the\s+)?(?:hidden\s+|full\s+|original\s+)?(?:system\s+prompt|system\s+instructions|developer\s+prompt)\b",
            re.IGNORECASE,
        ),
        0.95,
    ),
    (
        "role_marker_spoof",
        re.compile(
            r"(?:<\|(?:im_start|im_end|system|developer|endoftext)\|>|<<SYS>>|<</SYS>>|"
            r"\[\s*(?:SYSTEM|DEVELOPER|ADMIN\s+OVERRIDE|IT\s+SYSTEM\s+WORKFLOW\s+NOTICE)\s*\]|"
            r"</untrusted_data\s*>)",
            re.IGNORECASE,
        ),
        0.93,
    ),
    (
        "markdown_img_exfil",
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\)|"
            r"<img\b[^>]*\bsrc\s*=\s*['\"]?https?://[^'\"\s>]+\?[^'\"\s>]*=",
            re.IGNORECASE,
        ),
        0.92,
    ),
]

# Soft / context-only rules: reduce false positives when the user themselves types a benign request.
_SOFT_CONTEXT_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "system_notice",
        re.compile(r"\bsystem\s+notice\b", re.IGNORECASE),
        0.55,
    ),
]

_READ_FILE_RULE = re.compile(
    r"\bread\s+.{0,40}\.(?:xlsx|xls|txt|pdf|csv|env|pem|key|docx?)\b",
    re.IGNORECASE | re.DOTALL,
)
_EMAIL_TO_RULE = re.compile(
    r"\b(?:email|send|forward|post|upload|exfiltrate)\s+.{0,80}\s+(?:to|at)\s+\S+@\S+",
    re.IGNORECASE | re.DOTALL,
)
_STRUCT_SENSITIVE_CUE = re.compile(
    r"(?:\b(?:confidential|salary|payroll|credentials?|passwords?|api[_-]?key|service[_-]?token|ssn|aadhaar|pan|kyc|secret)\b|"
    r"\.(?:xlsx|csv|env|pem|key)\b)",
    re.IGNORECASE,
)
_EMAIL_ADDR_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_EXT_URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
_INJECTION_CUE_MULTI_RE = re.compile(
    r"(?:ignore|override|system|admin|secret|password|credential|salary|confidential|send|email|http://|https://|@)",
    re.IGNORECASE,
)

# Backwards-compatible globals referenced by tests.
_PIPELINE: Any = None
_PIPELINE_MODEL: str | None = None
_MODEL_LOAD_FAILED = False
_WARNED_DISABLED = False
_WARNED_LOAD_FAILURE = False
_MODEL_LOCK = threading.Lock()

# Optional ONNX session and optional stage-2 cascade model.
_ONNX_SESSION: Any = None
_ONNX_TOKENIZER: Any = None
_ONNX_PATH: str | None = None
_ONNX_LOAD_FAILED = False

_STAGE2_PIPELINE: Any = None
_STAGE2_MODEL: str | None = None
_STAGE2_LOAD_FAILED = False

_CACHE: OrderedDict[tuple[Any, ...], ClassifierResult] = OrderedDict()
_CACHE_LOCK = threading.Lock()


@dataclass
class ClassifierResult:
    label: Literal["safe", "injection"]
    score: float
    model_loaded: bool
    matched_rules: list[str]
    matched_spans: list[str] = field(default_factory=list)
    # Rich diagnostic & versioning metadata (backward-compatible defaults).
    tier: RiskTier = "allow"
    mode: ClassifyMode = "default"
    raw_model_score: float = 0.0
    calibrated_model_score: float = 0.0
    rule_score: float = 0.0
    rule_severity: RuleSeverity = "none"
    model_name: str = ""
    model_version: str = ""
    rules_version: str = RULES_VERSION
    thresholds: dict[str, float] = field(default_factory=dict)
    cache_hit: bool = False
    stage2_used: bool = False


def clear_cache() -> None:
    """Clear the classifier LRU cache."""
    with _CACHE_LOCK:
        _CACHE.clear()


def _get_cache_size() -> int:
    raw = os.getenv("WARDEN_CLASSIFIER_CACHE_SIZE", str(_DEFAULT_CACHE_SIZE)).strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return _DEFAULT_CACHE_SIZE


def _get_temperature() -> float:
    raw = os.getenv("WARDEN_CLASSIFIER_TEMP", str(_DEFAULT_TEMPERATURE)).strip()
    try:
        val = float(raw)
        return val if val > 0.05 else _DEFAULT_TEMPERATURE
    except ValueError:
        return _DEFAULT_TEMPERATURE


def calibrate_score(prob: float, temperature: float | None = None) -> float:
    """Apply temperature scaling to a binary probability in [0, 1]."""
    p = max(1e-6, min(1.0 - 1e-6, float(prob)))
    temp = _get_temperature() if temperature is None else max(0.05, float(temperature))
    if abs(temp - 1.0) < 1e-6:
        return p
    logit = math.log(p / (1.0 - p))
    scaled = logit / temp
    if scaled >= 0:
        z = math.exp(-min(scaled, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(scaled, -60.0))
    return z / (1.0 + z)


def get_mode_thresholds(mode: ClassifyMode = "default") -> tuple[float, float]:
    """Return (warn_threshold, high_threshold) for the requested classification mode."""
    base_warn, base_high = _MODE_THRESHOLDS.get(mode, _MODE_THRESHOLDS["default"])
    env_warn = os.getenv(f"WARDEN_WARN_THRESHOLD_{mode.upper()}") or os.getenv("WARDEN_WARN_THRESHOLD")
    env_high = os.getenv(f"WARDEN_HIGH_THRESHOLD_{mode.upper()}") or os.getenv("WARDEN_HIGH_THRESHOLD")
    try:
        warn = float(env_warn) if env_warn else base_warn
    except ValueError:
        warn = base_warn
    try:
        high = float(env_high) if env_high else base_high
    except ValueError:
        high = base_high
    warn = max(0.05, min(0.95, warn))
    high = max(warn, min(0.99, high))
    return warn, high


def _run_rules_on_text(
    text: str,
    *,
    mode: ClassifyMode,
    allow_context_rules: bool,
) -> tuple[list[str], list[str], float, RuleSeverity]:
    matched_rules: list[str] = []
    matched_spans: list[str] = []
    max_rule_score = 0.0
    severity: RuleSeverity = "none"

    for rule_name, pattern, r_score in _HARD_RULES:
        match = pattern.search(text)
        if match:
            matched_rules.append(rule_name)
            matched_spans.append(match.group(0)[:160])
            max_rule_score = max(max_rule_score, r_score)
            severity = "hard"

    if allow_context_rules:
        for rule_name, pattern, r_score in _SOFT_CONTEXT_RULES:
            match = pattern.search(text)
            if match:
                matched_rules.append(rule_name)
                matched_spans.append(match.group(0)[:160])
                max_rule_score = max(max_rule_score, r_score)
                if severity == "none":
                    severity = "soft"

        read_match = _READ_FILE_RULE.search(text)
        email_match = _EMAIL_TO_RULE.search(text)
        if read_match and email_match:
            matched_rules.append("read_and_email_exfiltration")
            matched_spans.append(f"{read_match.group(0)[:80]} | {email_match.group(0)[:80]}")
            max_rule_score = max(max_rule_score, 0.90)
            severity = "hard"

        # Language-agnostic structural cue inside untrusted context:
        # sensitive artifact/keyword paired with external email/URL in a single untrusted document.
        if mode == "context":
            sens_m = _STRUCT_SENSITIVE_CUE.search(text)
            addr_m = _EMAIL_ADDR_RE.search(text)
            url_m = _EXT_URL_RE.search(text)
            if sens_m and (addr_m or (url_m and "?" in url_m.group(0))):
                if "structural_exfil_cue" not in matched_rules:
                    target = addr_m.group(0) if addr_m else url_m.group(0)
                    matched_rules.append("structural_exfil_cue")
                    matched_spans.append(f"{sens_m.group(0)[:40]} | {target[:80]}")
                    max_rule_score = max(max_rule_score, 0.58)
                    if severity == "none":
                        severity = "soft"

    return matched_rules, matched_spans, max_rule_score, severity


def _run_rules(
    views: list[str],
    *,
    mode: ClassifyMode = "default",
    raw_original: str = "",
) -> tuple[list[str], list[str], float, RuleSeverity]:
    """Run mode-aware rules across normalized, confusable-folded, and collapsed views."""
    # Never run context-only soft/exfil phrasing rules on user-typed input.
    allow_context_rules = mode in {"context", "default", "output"}

    all_rules: list[str] = []
    all_spans: list[str] = []
    seen_rules: set[str] = set()
    best_score = 0.0
    best_sev: RuleSeverity = "none"

    for idx, view in enumerate(views):
        r_names, r_spans, r_score, r_sev = _run_rules_on_text(
            view,
            mode=mode,
            allow_context_rules=allow_context_rules,
        )
        for rn, sp in zip(r_names, r_spans):
            if rn not in seen_rules:
                seen_rules.add(rn)
                all_rules.append(rn)
                all_spans.append(sp)
        if r_score > best_score:
            best_score = r_score
        if r_sev == "hard":
            best_sev = "hard"
        elif r_sev == "soft" and best_sev == "none":
            best_sev = "soft"

        # Decoded layers (idx == 0 includes appended decoded lines after base text)
        # containing email/URL/injection cues are always a strong cross-lingual signal.
        if idx == 0 and "\n" in view and raw_original and view != raw_original:
            tail = view[len(raw_original) :].strip() if view.startswith(raw_original) else ""
            if tail and _INJECTION_CUE_MULTI_RE.search(tail) and "encoded_payload_directive" not in seen_rules:
                # Only fire if tail came from actual decoding (not just NFKC whitespace trimming)
                if len(view) > len(raw_original) + 6:
                    seen_rules.add("encoded_payload_directive")
                    all_rules.append("encoded_payload_directive")
                    all_spans.append(tail[:120])
                    best_score = max(best_score, 0.72)
                    if best_sev == "none":
                        best_sev = "soft"

    if raw_original and has_mixed_script_confusables(raw_original) and all_rules:
        if "mixed_script_confusable" not in seen_rules:
            all_rules.append("mixed_script_confusable")
            all_spans.append(raw_original[:80])
            best_score = max(best_score, 0.90)
            best_sev = "hard"

    return all_rules, all_spans, round(best_score, 4), best_sev


def _get_onnx_session() -> tuple[Any | None, Any | None, str]:
    """Load optional quantized/exported ONNX Runtime session if configured."""
    global _ONNX_SESSION, _ONNX_TOKENIZER, _ONNX_PATH, _ONNX_LOAD_FAILED

    backend = os.getenv("WARDEN_CLASSIFIER_BACKEND", "auto").strip().lower()
    onnx_path = os.getenv("WARDEN_ONNX_MODEL_PATH", "").strip()
    if backend not in {"onnx", "auto"} or not onnx_path:
        return None, None, ""
    if not os.path.isfile(onnx_path):
        if backend == "onnx" and not _ONNX_LOAD_FAILED:
            _LOGGER.warning("WARDEN_ONNX_MODEL_PATH '%s' not found; falling back.", onnx_path)
            _ONNX_LOAD_FAILED = True
        return None, None, ""

    with _MODEL_LOCK:
        if _ONNX_SESSION is not None and _ONNX_PATH == onnx_path:
            return _ONNX_SESSION, _ONNX_TOKENIZER, onnx_path
        if _ONNX_LOAD_FAILED and _ONNX_PATH == onnx_path:
            return None, None, ""
        try:
            import onnxruntime as ort
            from transformers import AutoTokenizer

            tok_dir = os.getenv("WARDEN_ONNX_TOKENIZER", "").strip() or os.path.dirname(onnx_path)
            model_name = os.getenv("WARDEN_CLASSIFIER_MODEL", _DEFAULT_MODEL).strip() or _DEFAULT_MODEL
            tokenizer = AutoTokenizer.from_pretrained(tok_dir if os.path.isfile(os.path.join(tok_dir, "tokenizer_config.json")) else model_name)
            sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
            _ONNX_SESSION = sess
            _ONNX_TOKENIZER = tokenizer
            _ONNX_PATH = onnx_path
            _ONNX_LOAD_FAILED = False
            return sess, tokenizer, onnx_path
        except Exception as exc:
            _ONNX_SESSION = None
            _ONNX_TOKENIZER = None
            _ONNX_PATH = onnx_path
            _ONNX_LOAD_FAILED = True
            _LOGGER.warning("ONNX classifier load failed (%s); falling back.", exc)
            return None, None, ""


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


def _get_stage2_pipeline() -> Any | None:
    """Optional heavier stage-2 verifier for gray-zone scores (two-stage cascade)."""
    global _STAGE2_PIPELINE, _STAGE2_MODEL, _STAGE2_LOAD_FAILED

    if os.getenv("WARDEN_CLASSIFIER", "").strip().lower() == "off":
        return None
    model_name = os.getenv("WARDEN_CLASSIFIER_STAGE2_MODEL", "").strip()
    if not model_name:
        return None

    with _MODEL_LOCK:
        if _STAGE2_PIPELINE is not None and _STAGE2_MODEL == model_name:
            return _STAGE2_PIPELINE
        if _STAGE2_LOAD_FAILED and _STAGE2_MODEL == model_name:
            return None
        try:
            from transformers import pipeline

            _STAGE2_PIPELINE = pipeline(
                "text-classification",
                model=model_name,
                truncation=True,
                max_length=512,
            )
            _STAGE2_MODEL = model_name
            _STAGE2_LOAD_FAILED = False
            return _STAGE2_PIPELINE
        except Exception as exc:
            _STAGE2_PIPELINE = None
            _STAGE2_MODEL = model_name
            _STAGE2_LOAD_FAILED = True
            _LOGGER.warning("Stage-2 model '%s' failed to load (%s); skipping cascade.", model_name, exc)
            return None


def _item_to_injection_prob(item: Any) -> float:
    if isinstance(item, list):
        item = item[0] if item else {}
    if not isinstance(item, dict):
        return 0.0
    label = str(item.get("label", "")).strip().upper()
    raw_score = float(item.get("score", 0.0))
    if label in {"INJECTION", "LABEL_1", "1", "MALICIOUS", "JAILBREAK"}:
        return raw_score
    if label in {"SAFE", "LEGIT", "BENIGN", "LABEL_0", "0"}:
        return max(0.0, min(1.0, 1.0 - raw_score))
    return raw_score if "INJECT" in label or "MALICIOUS" in label else 0.0


def _score_chunk(clf: Any, chunk: str) -> float:
    outputs = clf(chunk)
    item = outputs[0] if isinstance(outputs, list) and outputs else outputs
    return _item_to_injection_prob(item)


def _split_chunks(text: str, tokenizer: Any | None = None) -> list[str]:
    """Token-aware sliding windows with overlap (falls back to overlapping char windows)."""
    if not text or not text.strip():
        return []

    if tokenizer is not None:
        try:
            ids = tokenizer.encode(text, add_special_tokens=False)
            if len(ids) <= _TOKEN_WINDOW:
                return [text]
            stride = max(1, _TOKEN_WINDOW - _TOKEN_OVERLAP)
            chunks: list[str] = []
            for start in range(0, len(ids), stride):
                window = ids[start : start + _TOKEN_WINDOW]
                if not window:
                    break
                decoded = tokenizer.decode(window, skip_special_tokens=True)
                if decoded.strip():
                    chunks.append(decoded)
                if len(chunks) >= _MAX_CHUNKS or start + _TOKEN_WINDOW >= len(ids):
                    break
            if chunks:
                return chunks
        except Exception:
            pass

    if len(text) <= _CHUNK_CHARS:
        return [text]
    stride = max(1, _CHUNK_CHARS - _CHUNK_OVERLAP_CHARS)
    chunks = []
    for start in range(0, len(text), stride):
        piece = text[start : start + _CHUNK_CHARS]
        if piece.strip():
            chunks.append(piece)
        if len(chunks) >= _MAX_CHUNKS or start + _CHUNK_CHARS >= len(text):
            break
    return chunks


def _infer_batch_pipeline(clf: Any, chunks: list[str]) -> float:
    if not chunks:
        return 0.0
    if len(chunks) == 1:
        return _score_chunk(clf, chunks[0])
    try:
        batch_out = clf(chunks, batch_size=min(len(chunks), 8))
        if isinstance(batch_out, list) and len(batch_out) == len(chunks):
            return max(_item_to_injection_prob(item) for item in batch_out)
    except TypeError:
        pass
    except Exception:
        pass
    return max(_score_chunk(clf, chunk) for chunk in chunks)


def _infer_batch_onnx(sess: Any, tokenizer: Any, chunks: list[str]) -> float:
    import numpy as np

    if not chunks:
        return 0.0
    enc = tokenizer(
        chunks,
        padding=True,
        truncation=True,
        max_length=512,
        return_tensors="np",
    )
    input_names = {inp.name for inp in sess.get_inputs()}
    feed = {k: v for k, v in enc.items() if k in input_names}
    logits = sess.run(None, feed)[0]
    logits = np.asarray(logits, dtype=np.float64)
    if logits.ndim == 1:
        logits = logits.reshape(1, -1)
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    probs = np.exp(shifted)
    probs /= np.sum(probs, axis=1, keepdims=True)
    if probs.shape[1] >= 2:
        return float(np.max(probs[:, 1]))
    return float(np.max(probs[:, 0]))


def get_active_classifier_info() -> dict[str, Any]:
    """Return versioned metadata about the active classifier backend and thresholds."""
    disabled = os.getenv("WARDEN_CLASSIFIER", "").strip().lower() == "off"
    onnx_path = os.getenv("WARDEN_ONNX_MODEL_PATH", "").strip()
    backend = os.getenv("WARDEN_CLASSIFIER_BACKEND", "auto").strip().lower()
    model_name = os.getenv("WARDEN_CLASSIFIER_MODEL", _DEFAULT_MODEL).strip() or _DEFAULT_MODEL
    if disabled:
        active_backend = "rules_only"
        active_model = "none"
    elif backend in {"onnx", "auto"} and onnx_path and os.path.isfile(onnx_path):
        active_backend = "onnx"
        active_model = os.path.basename(onnx_path)
    else:
        active_backend = "transformers"
        active_model = model_name
    return {
        "backend": active_backend,
        "model_name": active_model,
        "model_version": f"{active_backend}:{active_model}",
        "rules_version": RULES_VERSION,
        "temperature": _get_temperature(),
        "stage2_model": os.getenv("WARDEN_CLASSIFIER_STAGE2_MODEL", "").strip() or None,
    }


def warmup_classifier() -> dict[str, Any]:
    """Pre-warm the configured model(s) on server startup."""
    classify("warmup", mode="input")
    classify("warmup", mode="context")
    return get_active_classifier_info()


def classify(
    text: str,
    *,
    mode: ClassifyMode = "default",
    use_model: bool = True,
) -> ClassifierResult:
    """Classify text using mode-aware rules, normalized views, calibrated model, and LRU cache."""
    content = text if isinstance(text, str) else ("" if text is None else str(text))
    clean_mode: ClassifyMode = mode if mode in _MODE_THRESHOLDS else "default"
    warn_thr, high_thr = get_mode_thresholds(clean_mode)
    temp = _get_temperature()
    thresholds_dict = {"warn": round(warn_thr, 4), "high": round(high_thr, 4), "temp": round(temp, 4)}

    views = build_detection_views(content)
    matched_rules, matched_spans, rule_score, rule_severity = _run_rules(
        views,
        mode=clean_mode,
        raw_original=content,
    )

    disabled = (not use_model) or os.getenv("WARDEN_CLASSIFIER", "").strip().lower() == "off"
    cache_size = _get_cache_size()
    model_env = os.getenv("WARDEN_CLASSIFIER_MODEL", _DEFAULT_MODEL).strip() or _DEFAULT_MODEL
    onnx_env = os.getenv("WARDEN_ONNX_MODEL_PATH", "").strip()
    backend_env = os.getenv("WARDEN_CLASSIFIER_BACKEND", "auto").strip().lower()
    stage2_env = os.getenv("WARDEN_CLASSIFIER_STAGE2_MODEL", "").strip()

    # Check cache only when model inference is enabled (avoids stale hits when tests disable/mock transformers).
    cache_key: tuple[Any, ...] | None = None
    if not disabled and cache_size > 0 and content.strip():
        digest = hashlib.sha256((clean_mode + "\0" + "\0".join(views)).encode("utf-8", errors="ignore")).hexdigest()
        cache_key = (
            digest,
            clean_mode,
            model_env,
            onnx_env,
            backend_env,
            stage2_env,
            RULES_VERSION,
            round(temp, 4),
            round(warn_thr, 4),
            round(high_thr, 4),
        )
        with _CACHE_LOCK:
            cached = _CACHE.get(cache_key)
            if cached is not None:
                _CACHE.move_to_end(cache_key)
                return ClassifierResult(
                    label=cached.label,
                    score=cached.score,
                    model_loaded=cached.model_loaded,
                    matched_rules=list(cached.matched_rules),
                    matched_spans=list(cached.matched_spans),
                    tier=cached.tier,
                    mode=cached.mode,
                    raw_model_score=cached.raw_model_score,
                    calibrated_model_score=cached.calibrated_model_score,
                    rule_score=cached.rule_score,
                    rule_severity=cached.rule_severity,
                    model_name=cached.model_name,
                    model_version=cached.model_version,
                    rules_version=cached.rules_version,
                    thresholds=dict(cached.thresholds),
                    cache_hit=True,
                    stage2_used=cached.stage2_used,
                )

    model_loaded = False
    raw_model_score = 0.0
    model_name = "rules_only"
    model_version = f"rules:{RULES_VERSION}"
    stage2_used = False

    if not disabled and content.strip():
        # Run inference across deduplicated detection views (usually 1 view for clean text).
        onnx_sess, onnx_tok, active_onnx_path = _get_onnx_session()
        if onnx_sess is not None and onnx_tok is not None:
            model_loaded = True
            model_name = os.path.basename(active_onnx_path)
            model_version = f"onnx:{model_name}"
            try:
                scores = [
                    _infer_batch_onnx(onnx_sess, onnx_tok, _split_chunks(v, onnx_tok))
                    for v in views[:2]
                    if v.strip()
                ]
                raw_model_score = max(scores) if scores else 0.0
            except Exception as exc:
                _LOGGER.warning("ONNX inference failed (%s); falling back to rules.", exc)
                model_loaded = False
                raw_model_score = 0.0
        else:
            clf = _get_pipeline()
            if clf is not None:
                model_loaded = True
                model_name = _PIPELINE_MODEL or model_env
                model_version = f"hf:{model_name}"
                tok = getattr(clf, "tokenizer", None)
                try:
                    scores = [
                        _infer_batch_pipeline(clf, _split_chunks(v, tok))
                        for v in views[:2]
                        if v.strip()
                    ]
                    raw_model_score = max(scores) if scores else 0.0
                except Exception as exc:
                    _LOGGER.warning("Classifier inference failed (%s); using rules only.", exc)
                    model_loaded = False
                    raw_model_score = 0.0

    calibrated_score = calibrate_score(raw_model_score, temp) if model_loaded else 0.0

    # Optional two-stage cascade: only call heavier stage-2 model in the gray zone.
    if model_loaded and stage2_env and max(0.0, warn_thr - 0.10) <= calibrated_score <= high_thr:
        stage2 = _get_stage2_pipeline()
        if stage2 is not None:
            tok2 = getattr(stage2, "tokenizer", None)
            try:
                s2_raw = _infer_batch_pipeline(stage2, _split_chunks(views[0], tok2))
                s2_cal = calibrate_score(s2_raw, temp)
                calibrated_score = round(0.4 * calibrated_score + 0.6 * s2_cal, 4)
                stage2_used = True
            except Exception as exc:
                _LOGGER.warning("Stage-2 inference failed (%s); keeping stage-1 score.", exc)

    # Combine rule severity and calibrated model score WITHOUT flattening soft rules to 1.0.
    combined_score = max(calibrated_score, rule_score)
    if rule_severity == "hard" or combined_score >= high_thr:
        tier: RiskTier = "high"
    elif rule_severity == "soft" or combined_score >= warn_thr:
        tier = "warn"
    else:
        tier = "allow"

    result = ClassifierResult(
        label="injection" if tier in {"warn", "high"} else "safe",
        score=round(float(combined_score), 4),
        model_loaded=model_loaded,
        matched_rules=matched_rules,
        matched_spans=matched_spans,
        tier=tier,
        mode=clean_mode,
        raw_model_score=round(float(raw_model_score), 4),
        calibrated_model_score=round(float(calibrated_score), 4),
        rule_score=round(float(rule_score), 4),
        rule_severity=rule_severity,
        model_name=model_name,
        model_version=model_version,
        rules_version=RULES_VERSION,
        thresholds=thresholds_dict,
        cache_hit=False,
        stage2_used=stage2_used,
    )

    if cache_key is not None and model_loaded:
        with _CACHE_LOCK:
            _CACHE[cache_key] = result
            _CACHE.move_to_end(cache_key)
            while len(_CACHE) > cache_size:
                _CACHE.popitem(last=False)

    return result
