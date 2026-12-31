"""WardenAI Phase 5: Dataset validation, profiling, and TF-IDF + Logistic Regression baseline training.

This script strictly loads only `train.jsonl` and `validation.jsonl` for profiling
and model fitting. `test.jsonl` is NEVER parsed or used for training, feature
selection, threshold tuning, or model selection (only its SHA-256 fingerprint is
recorded to verify it remains untouched).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import random
import time
import unicodedata
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.utils.class_weight import compute_class_weight

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "phase5_config.json"


def normalize_text(value: str) -> str:
    """Match Phase 4 normalization exactly (NFKC + casefold + collapse whitespace)."""
    return " ".join(unicodedata.normalize("NFKC", str(value)).casefold().split())


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def resolve_repo_path(value: str | Path, repo_root: Path = REPO_ROOT) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (repo_root / path)


def load_jsonl_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {path} line {line_no}: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"Expected JSON object in {path} line {line_no}")
            records.append(record)
    return records


def validate_split_records(
    records: list[dict[str, Any]],
    expected_split: str,
    required_fields: list[str],
    valid_labels: set[int],
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Validate schema, label values, split consistency, IDs, and intra-split uniqueness."""
    issues: list[str] = []
    seen_ids: set[str] = set()
    seen_norm: set[str] = set()
    duplicate_ids = 0
    duplicate_texts = 0
    id_mismatches = 0
    source_missing = 0

    for idx, row in enumerate(records, start=1):
        missing = [field for field in required_fields if field not in row]
        if missing:
            issues.append(f"{expected_split}[{idx}]: missing fields {missing}")
            continue

        text = row["text"]
        if not isinstance(text, str) or not text.strip():
            issues.append(f"{expected_split}[{idx}]: empty or non-string text")
            continue

        label = row["label"]
        if isinstance(label, bool) or not isinstance(label, int) or label not in valid_labels:
            issues.append(f"{expected_split}[{idx}]: invalid label {label!r}")

        if row["split"] != expected_split:
            issues.append(
                f"{expected_split}[{idx}]: split mismatch ({row['split']!r} != {expected_split!r})"
            )

        source = row["source"]
        if not isinstance(source, str) or not source.strip():
            source_missing += 1
            issues.append(f"{expected_split}[{idx}]: invalid source {source!r}")

        sources = row["sources"]
        if not isinstance(sources, list) or not sources or not all(
            isinstance(s, str) and s.strip() for s in sources
        ):
            issues.append(f"{expected_split}[{idx}]: invalid sources list {sources!r}")
        elif source not in sources:
            issues.append(
                f"{expected_split}[{idx}]: representative source {source!r} not in sources {sources!r}"
            )

        if not isinstance(row["source_split_assignments"], list):
            issues.append(f"{expected_split}[{idx}]: source_split_assignments must be a list")

        if not isinstance(row["metadata"], dict):
            issues.append(f"{expected_split}[{idx}]: metadata must be a dict")

        norm = normalize_text(text)
        expected_id = sha256_text(norm)
        record_id = row["id"]
        if record_id != expected_id:
            id_mismatches += 1
            if id_mismatches <= 5:
                issues.append(
                    f"{expected_split}[{idx}]: id mismatch (got {record_id!r}, expected {expected_id!r})"
                )

        if record_id in seen_ids:
            duplicate_ids += 1
        seen_ids.add(record_id)

        if norm in seen_norm:
            duplicate_texts += 1
        seen_norm.add(norm)

    if duplicate_ids:
        issues.append(f"{expected_split}: {duplicate_ids} duplicate record IDs detected")
    if duplicate_texts:
        issues.append(f"{expected_split}: {duplicate_texts} duplicate normalized texts detected")
    if id_mismatches > 5:
        issues.append(f"{expected_split}: {id_mismatches} total ID mismatches detected")
    if expected_count is not None and len(records) != expected_count:
        issues.append(
            f"{expected_split}: record count mismatch (got {len(records)}, expected {expected_count})"
        )

    return {
        "split": expected_split,
        "record_count": len(records),
        "unique_ids": len(seen_ids),
        "unique_normalized_texts": len(seen_norm),
        "duplicate_ids": duplicate_ids,
        "duplicate_normalized_texts": duplicate_texts,
        "id_mismatches": id_mismatches,
        "missing_sources": source_missing,
        "issues": issues,
        "status": "PASS" if not issues else "FAIL",
        "_norm_set": seen_norm,
    }


def _length_stats(values: list[int]) -> dict[str, float]:
    arr = np.asarray(values, dtype=np.float64)
    if arr.size == 0:
        return {"min": 0.0, "p50": 0.0, "mean": 0.0, "p95": 0.0, "max": 0.0}
    return {
        "min": round(float(np.min(arr)), 2),
        "p50": round(float(np.percentile(arr, 50)), 2),
        "mean": round(float(np.mean(arr)), 2),
        "p95": round(float(np.percentile(arr, 95)), 2),
        "max": round(float(np.max(arr)), 2),
    }


def profile_split(records: list[dict[str, Any]], split_name: str) -> dict[str, Any]:
    """Compute descriptive statistics for a split (label, source, length, metadata)."""
    label_counts = Counter(str(r["label"]) for r in records)
    total = len(records)
    source_counts = Counter(r["source"] for r in records)
    sources_membership_counts = Counter()
    source_label_counts: dict[str, Counter[str]] = defaultdict(Counter)
    source_membership_label_counts: dict[str, Counter[str]] = defaultdict(Counter)
    metadata_keys = Counter()
    multi_source_records = 0

    char_lengths: list[int] = []
    word_lengths: list[int] = []

    for row in records:
        label_str = str(row["label"])
        source = row["source"]
        source_label_counts[source][label_str] += 1
        if len(row["sources"]) > 1:
            multi_source_records += 1
        for src in row["sources"]:
            sources_membership_counts[src] += 1
            source_membership_label_counts[src][label_str] += 1
        for key in row["metadata"].keys():
            metadata_keys[key] += 1
        text = row["text"]
        char_lengths.append(len(text))
        word_lengths.append(len(text.split()))

    return {
        "split": split_name,
        "total_records": total,
        "label_counts": {k: int(label_counts.get(k, 0)) for k in ("0", "1")},
        "label_ratios": {
            k: round(label_counts.get(k, 0) / total, 6) if total else 0.0
            for k in ("0", "1")
        },
        "source_counts_representative": dict(sorted(source_counts.items())),
        "source_label_counts_representative": {
            src: {k: int(cnt.get(k, 0)) for k in ("0", "1")}
            for src, cnt in sorted(source_label_counts.items())
        },
        "source_counts_all_contributing": dict(sorted(sources_membership_counts.items())),
        "source_label_counts_all_contributing": {
            src: {k: int(cnt.get(k, 0)) for k in ("0", "1")}
            for src, cnt in sorted(source_membership_label_counts.items())
        },
        "multi_source_overlap_records": multi_source_records,
        "text_length_chars": _length_stats(char_lengths),
        "text_length_words": _length_stats(word_lengths),
        "metadata_key_presence": dict(sorted(metadata_keys.items())),
    }


def validate_and_profile_datasets(
    config: dict[str, Any],
    input_dir: Path,
    output_dir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Load, validate, check leakage, and profile train & validation datasets only."""
    files = config["input_files"]
    expected_counts = config.get("expected_counts", {})
    required_fields = config["required_record_fields"]
    valid_labels = {int(x) for x in config["valid_labels"]}

    train_path = input_dir / files["train"]
    val_path = input_dir / files["validation"]
    test_path = input_dir / files["test_untouched"]

    if not train_path.exists():
        raise FileNotFoundError(f"Missing train dataset: {train_path}")
    if not val_path.exists():
        raise FileNotFoundError(f"Missing validation dataset: {val_path}")

    train_records = load_jsonl_records(train_path)
    val_records = load_jsonl_records(val_path)

    train_val = validate_split_records(
        train_records, "train", required_fields, valid_labels, expected_counts.get("train")
    )
    val_val = validate_split_records(
        val_records, "validation", required_fields, valid_labels, expected_counts.get("validation")
    )

    train_norm_set = train_val.pop("_norm_set")
    val_norm_set = val_val.pop("_norm_set")
    overlap_count = len(train_norm_set & val_norm_set)

    leakage_issues: list[str] = []
    if overlap_count > 0:
        leakage_issues.append(
            f"Cross-split normalized text leakage between train and validation: {overlap_count}"
        )

    all_issues = train_val["issues"] + val_val["issues"] + leakage_issues
    integrity_status = "PASS" if not all_issues else "FAIL"

    # Record file fingerprints only (test.jsonl is NEVER parsed or inspected for modeling).
    input_hashes: dict[str, dict[str, Any]] = {
        "train.jsonl": {
            "path": str(train_path),
            "bytes": train_path.stat().st_size,
            "sha256": sha256_file(train_path),
            "used_for": "training_and_profiling",
        },
        "validation.jsonl": {
            "path": str(val_path),
            "bytes": val_path.stat().st_size,
            "sha256": sha256_file(val_path),
            "used_for": "validation_evaluation_and_profiling",
        },
    }
    if test_path.exists():
        input_hashes["test.jsonl"] = {
            "path": str(test_path),
            "bytes": test_path.stat().st_size,
            "sha256": sha256_file(test_path),
            "used_for": "untouched_fingerprint_only_not_parsed",
        }

    train_profile = profile_split(train_records, "train")
    val_profile = profile_split(val_records, "validation")

    profile: dict[str, Any] = {
        "project": config["project"],
        "phase": config["phase"],
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "test_split_accessed_for_modeling": False,
        "integrity_validation": {
            "status": integrity_status,
            "train": train_val,
            "validation": val_val,
            "train_validation_normalized_overlap": overlap_count,
            "issues": all_issues,
        },
        "input_file_fingerprints": input_hashes,
        "splits": {
            "train": train_profile,
            "validation": val_profile,
        },
        "notes": [
            "test.jsonl was intentionally excluded from loading, profiling, training, feature selection, threshold tuning, and model selection.",
            "Source counts are reported both by representative `source` and by all contributing `sources`.",
        ],
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    profile_path = output_dir / config["artifacts"]["dataset_profile"]
    profile_path.write_text(json.dumps(profile, indent=2, ensure_ascii=False), encoding="utf-8")

    if integrity_status != "PASS":
        raise ValueError(f"Dataset integrity validation FAILED: {all_issues}")

    return train_records, val_records, profile


def build_vectorizer(config: dict[str, Any]) -> FeatureUnion:
    word_cfg = config["features"]["word_tfidf"]
    char_cfg = config["features"]["char_tfidf"]

    word_vectorizer = TfidfVectorizer(
        analyzer=word_cfg["analyzer"],
        ngram_range=tuple(word_cfg["ngram_range"]),
        min_df=int(word_cfg["min_df"]),
        max_features=int(word_cfg["max_features"]),
        sublinear_tf=bool(word_cfg["sublinear_tf"]),
        lowercase=bool(word_cfg["lowercase"]),
        strip_accents=word_cfg["strip_accents"],
        token_pattern=word_cfg["token_pattern"],
    )
    char_vectorizer = TfidfVectorizer(
        analyzer=char_cfg["analyzer"],
        ngram_range=tuple(char_cfg["ngram_range"]),
        min_df=int(char_cfg["min_df"]),
        max_features=int(char_cfg["max_features"]),
        sublinear_tf=bool(char_cfg["sublinear_tf"]),
        lowercase=bool(char_cfg["lowercase"]),
    )
    return FeatureUnion(
        transformer_list=[
            ("word", word_vectorizer),
            ("char", char_vectorizer),
        ]
    )


def build_classifier(config: dict[str, Any]) -> LogisticRegression:
    model_cfg = config["model"]
    return LogisticRegression(
        C=float(model_cfg["C"]),
        class_weight=model_cfg["class_weight"],
        solver=model_cfg["solver"],
        max_iter=int(model_cfg["max_iter"]),
        random_state=int(model_cfg["random_state"]),
    )


def extract_top_features(
    vectorizer: FeatureUnion,
    classifier: LogisticRegression,
    top_k: int = 20,
) -> dict[str, list[dict[str, Any]]]:
    feature_names = vectorizer.get_feature_names_out()
    coefs = classifier.coef_[0]
    top_pos_idx = np.argsort(coefs)[-top_k:][::-1]
    top_neg_idx = np.argsort(coefs)[:top_k]

    def _format(indices: np.ndarray) -> list[dict[str, Any]]:
        return [
            {"feature": str(feature_names[i]), "weight": round(float(coefs[i]), 6)}
            for i in indices
        ]

    return {
        "top_attack_label_1": _format(top_pos_idx),
        "top_benign_label_0": _format(top_neg_idx),
    }


def train_baseline(
    config_path: Path = DEFAULT_CONFIG_PATH,
    input_dir: Path | None = None,
    output_dir: Path | None = None,
    train_records: list[dict[str, Any]] | None = None,
    profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = load_config(config_path)
    seed = int(config["random_seed"])
    random.seed(seed)
    np.random.seed(seed)

    resolved_input_dir = input_dir or resolve_repo_path(config["input_dir"])
    resolved_output_dir = output_dir or resolve_repo_path(config["output_dir"])
    resolved_output_dir.mkdir(parents=True, exist_ok=True)

    if train_records is None or profile is None:
        train_records, _, profile = validate_and_profile_datasets(
            config=config,
            input_dir=resolved_input_dir,
            output_dir=resolved_output_dir,
        )

    texts = [r["text"] for r in train_records]
    labels = np.asarray([int(r["label"]) for r in train_records], dtype=np.int64)

    classes = np.array([0, 1], dtype=np.int64)
    balanced_weights = compute_class_weight(class_weight="balanced", classes=classes, y=labels)
    class_weight_map = {str(int(c)): round(float(w), 6) for c, w in zip(classes, balanced_weights)}

    t0 = time.perf_counter()
    vectorizer = build_vectorizer(config)
    X_train = vectorizer.fit_transform(texts)
    fit_vec_seconds = time.perf_counter() - t0

    t1 = time.perf_counter()
    classifier = build_classifier(config)
    classifier.fit(X_train, labels)
    fit_clf_seconds = time.perf_counter() - t1

    pipeline = Pipeline(
        steps=[
            ("tfidf", vectorizer),
            ("clf", classifier),
        ]
    )

    artifacts = config["artifacts"]
    vec_path = resolved_output_dir / artifacts["tfidf_vectorizer"]
    model_path = resolved_output_dir / artifacts["baseline_model"]
    meta_path = resolved_output_dir / artifacts["training_metadata"]

    joblib.dump(vectorizer, vec_path, compress=3)
    joblib.dump(pipeline, model_path, compress=3)

    word_vec = dict(vectorizer.transformer_list)["word"]
    char_vec = dict(vectorizer.transformer_list)["char"]
    n_word_features = len(word_vec.vocabulary_)
    n_char_features = len(char_vec.vocabulary_)

    training_metadata: dict[str, Any] = {
        "project": config["project"],
        "phase": config["phase"],
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "python_version": platform.python_version(),
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "joblib_version": joblib.__version__,
        "training_split_records": int(len(labels)),
        "training_label_counts": {
            "0": int(np.sum(labels == 0)),
            "1": int(np.sum(labels == 1)),
        },
        "computed_balanced_class_weights": class_weight_map,
        "test_split_used": False,
        "features": {
            "word_tfidf": config["features"]["word_tfidf"],
            "char_tfidf": config["features"]["char_tfidf"],
            "word_feature_count": int(n_word_features),
            "char_feature_count": int(n_char_features),
            "total_feature_count": int(X_train.shape[1]),
            "train_matrix_nnz": int(X_train.nnz),
        },
        "model": {
            **config["model"],
            "n_iter": [int(x) for x in classifier.n_iter_.tolist()],
            "converged": bool(np.all(classifier.n_iter_ < classifier.max_iter)),
            "intercept": round(float(classifier.intercept_[0]), 6),
        },
        "timing_seconds": {
            "vectorize_fit_transform": round(fit_vec_seconds, 4),
            "classifier_fit": round(fit_clf_seconds, 4),
            "total_fit": round(fit_vec_seconds + fit_clf_seconds, 4),
        },
        "artifacts": {
            "baseline_model": {
                "filename": artifacts["baseline_model"],
                "bytes": model_path.stat().st_size,
                "sha256": sha256_file(model_path),
            },
            "tfidf_vectorizer": {
                "filename": artifacts["tfidf_vectorizer"],
                "bytes": vec_path.stat().st_size,
                "sha256": sha256_file(vec_path),
            },
        },
        "top_features": extract_top_features(vectorizer, classifier, top_k=20),
        "input_train_sha256": profile["input_file_fingerprints"]["train.jsonl"]["sha256"],
    }

    meta_path.write_text(
        json.dumps(training_metadata, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return training_metadata


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train WardenAI Phase 5 TF-IDF + LR baseline.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--input-dir", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    meta = train_baseline(
        config_path=args.config,
        input_dir=args.input_dir,
        output_dir=args.output_dir,
    )
    print("=" * 60)
    print("WARDENAI PHASE 5 BASELINE TRAINING COMPLETE")
    print("=" * 60)
    print(f"Train records: {meta['training_split_records']}")
    print(f"Total features: {meta['features']['total_feature_count']} "
          f"(word={meta['features']['word_feature_count']}, char={meta['features']['char_feature_count']})")
    print(f"Class weights: {meta['computed_balanced_class_weights']}")
    print(f"Converged: {meta['model']['converged']} (n_iter={meta['model']['n_iter']})")
    print(f"Total fit time: {meta['timing_seconds']['total_fit']}s")


if __name__ == "__main__":
    main()
