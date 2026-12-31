"""WardenAI Phase 6: Reproducible CPU-feasible model training & comparison.

Reuses the Phase 5 TF-IDF vectorizer (`data_pipeline/phase5/tfidf_vectorizer.joblib`)
and the saved Phase 5 baseline (`data_pipeline/phase5/baseline_model.joblib`) as the
exact benchmark anchor. Fits candidate linear/probabilistic/ensemble models strictly
on `data_pipeline/unified/train.jsonl` and caches their pipelines in `candidates/`
for evaluation on `validation.jsonl` by `evaluate_models.py`.

`test.jsonl` is NEVER parsed, inspected, or used during Phase 6.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import random
import sys
import time
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

REPO_ROOT = Path(__file__).resolve().parents[2]
UNIFIED_DIR = REPO_ROOT / "data_pipeline" / "unified"
PHASE5_DIR = REPO_ROOT / "data_pipeline" / "phase5"
PHASE6_DIR = REPO_ROOT / "data_pipeline" / "phase6"
CANDIDATES_DIR = PHASE6_DIR / "candidates"

RANDOM_SEED = 42


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def build_candidate_specs(random_seed: int = RANDOM_SEED) -> list[dict[str, Any]]:
    """Return CPU-feasible candidate classifier specifications."""
    return [
        {
            "name": "logreg_c0_5_balanced",
            "family": "LogisticRegression",
            "supports_proba": True,
            "hyperparameters": {
                "C": 0.5,
                "class_weight": "balanced",
                "solver": "lbfgs",
                "max_iter": 2000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: LogisticRegression(
                C=0.5,
                class_weight="balanced",
                solver="lbfgs",
                max_iter=2000,
                random_state=random_seed,
            ),
            "note": "Stronger L2 regularization than Phase 5 baseline (C=1.0) to reduce source-shortcut overfitting.",
        },
        {
            "name": "logreg_c3_balanced",
            "family": "LogisticRegression",
            "supports_proba": True,
            "hyperparameters": {
                "C": 3.0,
                "class_weight": "balanced",
                "solver": "lbfgs",
                "max_iter": 2000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: LogisticRegression(
                C=3.0,
                class_weight="balanced",
                solver="lbfgs",
                max_iter=2000,
                random_state=random_seed,
            ),
            "note": "Weaker L2 regularization than Phase 5 baseline to capture rarer attack n-grams.",
        },
        {
            "name": "logreg_c1_unweighted",
            "family": "LogisticRegression",
            "supports_proba": True,
            "hyperparameters": {
                "C": 1.0,
                "class_weight": None,
                "solver": "lbfgs",
                "max_iter": 2000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: LogisticRegression(
                C=1.0,
                class_weight=None,
                solver="lbfgs",
                max_iter=2000,
                random_state=random_seed,
            ),
            "note": "Unweighted logistic regression control to test precision vs recall trade-off under class imbalance.",
        },
        {
            "name": "linear_svc_c0_5_balanced",
            "family": "LinearSVC",
            "supports_proba": False,
            "hyperparameters": {
                "C": 0.5,
                "class_weight": "balanced",
                "max_iter": 5000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: LinearSVC(
                C=0.5,
                class_weight="balanced",
                max_iter=5000,
                random_state=random_seed,
            ),
            "note": "Max-margin Linear SVM (decision_function only; no native calibrated probabilities).",
        },
        {
            "name": "calibrated_linear_svc_c0_5",
            "family": "CalibratedLinearSVC",
            "supports_proba": True,
            "hyperparameters": {
                "base_C": 0.5,
                "class_weight": "balanced",
                "calibration_method": "sigmoid",
                "cv": 5,
                "max_iter": 5000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: CalibratedClassifierCV(
                estimator=LinearSVC(
                    C=0.5,
                    class_weight="balanced",
                    max_iter=5000,
                    random_state=random_seed,
                ),
                method="sigmoid",
                cv=5,
            ),
            "note": "Platt-calibrated LinearSVC (C=0.5, balanced) providing probability outputs.",
        },
        {
            "name": "calibrated_linear_svc_c1_0",
            "family": "CalibratedLinearSVC",
            "supports_proba": True,
            "hyperparameters": {
                "base_C": 1.0,
                "class_weight": "balanced",
                "calibration_method": "sigmoid",
                "cv": 5,
                "max_iter": 5000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: CalibratedClassifierCV(
                estimator=LinearSVC(
                    C=1.0,
                    class_weight="balanced",
                    max_iter=5000,
                    random_state=random_seed,
                ),
                method="sigmoid",
                cv=5,
            ),
            "note": "Platt-calibrated LinearSVC (C=1.0, balanced) providing probability outputs.",
        },
        {
            "name": "sgd_modified_huber_balanced",
            "family": "SGDClassifier",
            "supports_proba": True,
            "hyperparameters": {
                "loss": "modified_huber",
                "alpha": 1e-4,
                "class_weight": "balanced",
                "max_iter": 1000,
                "random_state": random_seed,
            },
            "estimator_fn": lambda: SGDClassifier(
                loss="modified_huber",
                alpha=1e-4,
                class_weight="balanced",
                max_iter=1000,
                random_state=random_seed,
            ),
            "note": "SGD linear classifier with smooth modified Huber margin loss and probability estimates.",
        },
        {
            "name": "complement_nb_alpha0_5",
            "family": "ComplementNB",
            "supports_proba": True,
            "hyperparameters": {"alpha": 0.5},
            "estimator_fn": lambda: ComplementNB(alpha=0.5),
            "note": "Complement Naive Bayes designed for imbalanced text classification.",
        },
    ]


def train_candidates(
    unified_dir: Path = UNIFIED_DIR,
    phase5_dir: Path = PHASE5_DIR,
    phase6_dir: Path = PHASE6_DIR,
    random_seed: int = RANDOM_SEED,
) -> dict[str, Any]:
    random.seed(random_seed)
    np.random.seed(random_seed)

    train_path = unified_dir / "train.jsonl"
    vec_path = phase5_dir / "tfidf_vectorizer.joblib"
    p5_model_path = phase5_dir / "baseline_model.joblib"

    for req in (train_path, vec_path, p5_model_path):
        if not req.exists():
            raise FileNotFoundError(f"Required input missing: {req}")

    candidates_dir = phase6_dir / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)

    print("[PHASE 6] Loading train.jsonl and reusing Phase 5 TF-IDF vectorizer ...")
    train_records = load_jsonl(train_path)
    train_texts = [r["text"] for r in train_records]
    y_train = np.asarray([int(r["label"]) for r in train_records], dtype=np.int64)

    vectorizer = joblib.load(vec_path)
    t_vec0 = time.perf_counter()
    X_train = vectorizer.transform(train_texts)
    vec_transform_s = round(time.perf_counter() - t_vec0, 4)
    print(f"[PHASE 6] Transformed train matrix {X_train.shape} (nnz={X_train.nnz}) in {vec_transform_s:.2f}s")

    trained_manifest: list[dict[str, Any]] = [
        {
            "name": "phase5_baseline_logreg",
            "family": "LogisticRegression",
            "source": "reused_phase5_artifact",
            "supports_proba": True,
            "model_path": str(p5_model_path),
            "fit_seconds": 31.3644,
            "hyperparameters": {
                "C": 1.0,
                "class_weight": "balanced",
                "solver": "lbfgs",
                "max_iter": 2000,
                "random_state": 42,
            },
            "note": "Exact Phase 5 baseline artifact loaded directly without retraining.",
            "sha256": sha256_file(p5_model_path),
            "bytes": p5_model_path.stat().st_size,
        }
    ]

    for spec in build_candidate_specs(random_seed=random_seed):
        name = spec["name"]
        print(f"[PHASE 6] Fitting candidate: {name} ...")
        clf = spec["estimator_fn"]()
        t0 = time.perf_counter()
        clf.fit(X_train, y_train)
        fit_s = round(time.perf_counter() - t0, 4)

        pipeline = Pipeline(steps=[("tfidf", vectorizer), ("clf", clf)])
        out_path = candidates_dir / f"{name}.joblib"
        joblib.dump(pipeline, out_path, compress=3)

        n_iter = None
        if hasattr(clf, "n_iter_"):
            raw_it = getattr(clf, "n_iter_")
            n_iter = raw_it.tolist() if hasattr(raw_it, "tolist") else int(raw_it)

        trained_manifest.append({
            "name": name,
            "family": spec["family"],
            "source": "phase6_trained_on_reused_phase5_vectorizer",
            "supports_proba": spec["supports_proba"],
            "model_path": str(out_path),
            "fit_seconds": fit_s,
            "classifier_fit_seconds": fit_s,
            "n_iter": n_iter,
            "hyperparameters": spec["hyperparameters"],
            "note": spec["note"],
            "sha256": sha256_file(out_path),
            "bytes": out_path.stat().st_size,
        })
        print(f"[PHASE 6]   Saved {out_path.name} ({out_path.stat().st_size} bytes, fit={fit_s:.3f}s)")

    manifest_doc: dict[str, Any] = {
        "project": "WardenAI",
        "phase": "phase6",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": random_seed,
        "python_version": platform.python_version(),
        "sklearn_version": sklearn.__version__,
        "train_records": int(len(y_train)),
        "train_sha256": sha256_file(train_path),
        "reused_vectorizer_path": str(vec_path),
        "reused_vectorizer_sha256": sha256_file(vec_path),
        "vectorizer_transform_train_seconds": vec_transform_s,
        "test_split_used": False,
        "transformer_deferred_reason": (
            "Local environment is CPU-only (no CUDA GPU). Fine-tuning a pretrained transformer "
            "(e.g., DeBERTa-v3-base) over 15,786 rows is deferred to Kaggle/GPU to stay within "
            "CPU compute constraints."
        ),
        "candidates": trained_manifest,
    }
    manifest_path = phase6_dir / "candidates_manifest.json"
    manifest_path.write_text(json.dumps(manifest_doc, indent=2), encoding="utf-8")
    return manifest_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Train WardenAI Phase 6 candidate models.")
    parser.add_argument("--unified-dir", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--phase5-dir", type=Path, default=PHASE5_DIR)
    parser.add_argument("--phase6-dir", type=Path, default=PHASE6_DIR)
    parser.add_argument("--seed", type=int, default=RANDOM_SEED)
    args = parser.parse_args()
    train_candidates(args.unified_dir, args.phase5_dir, args.phase6_dir, args.seed)


if __name__ == "__main__":
    main()
