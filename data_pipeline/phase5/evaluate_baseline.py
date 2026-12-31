"""WardenAI Phase 5: Validation evaluation, source-wise breakdown, and confusion matrix plotting.

Evaluates the saved baseline model strictly on `validation.jsonl`.
`test.jsonl` is NEVER loaded, evaluated, or used for tuning.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)

from train_baseline import (
    DEFAULT_CONFIG_PATH,
    load_config,
    load_jsonl_records,
    resolve_repo_path,
    sha256_file,
)


def _safe_round(value: float | None, digits: int = 6) -> float | None:
    return None if value is None else round(float(value), digits)


def compute_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
) -> dict[str, Any]:
    """Compute standard binary classification metrics safely even for small/single-class slices."""
    n = int(y_true.size)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    unique_classes = np.unique(y_true)
    has_both_classes = unique_classes.size == 2

    roc_auc: float | None = None
    pr_auc: float | None = None
    ll: float | None = None
    if has_both_classes:
        roc_auc = float(roc_auc_score(y_true, y_prob))
        pr_auc = float(average_precision_score(y_true, y_prob))
    if n > 0:
        clipped = np.clip(y_prob, 1e-15, 1.0 - 1e-15)
        ll = float(log_loss(y_true, clipped, labels=[0, 1]))

    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else None
    fnr = (fn / (fn + tp)) if (fn + tp) > 0 else None

    return {
        "n_samples": n,
        "actual_counts": {"0": int(np.sum(y_true == 0)), "1": int(np.sum(y_true == 1))},
        "predicted_counts": {"0": int(np.sum(y_pred == 0)), "1": int(np.sum(y_pred == 1))},
        "accuracy": _safe_round(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": _safe_round(balanced_accuracy_score(y_true, y_pred))
        if has_both_classes
        else None,
        "precision": _safe_round(precision_score(y_true, y_pred, zero_division=0)),
        "recall": _safe_round(recall_score(y_true, y_pred, zero_division=0)),
        "f1": _safe_round(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": _safe_round(roc_auc),
        "pr_auc_average_precision": _safe_round(pr_auc),
        "log_loss": _safe_round(ll),
        "false_positive_rate": _safe_round(fpr),
        "false_negative_rate": _safe_round(fnr),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "confusion_matrix_counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _aggregate_source_metrics(per_source: dict[str, dict[str, Any]]) -> dict[str, Any]:
    metric_keys = ("accuracy", "precision", "recall", "f1", "roc_auc")
    macro: dict[str, float | None] = {}
    weighted: dict[str, float | None] = {}

    for key in metric_keys:
        vals = [(m[key], m["n_samples"]) for m in per_source.values() if m[key] is not None]
        if not vals:
            macro[key] = None
            weighted[key] = None
            continue
        macro[key] = round(float(np.mean([v for v, _ in vals])), 6)
        total_w = sum(w for _, w in vals)
        weighted[key] = round(float(sum(v * w for v, w in vals) / total_w), 6) if total_w else None

    return {"macro_average": macro, "sample_weighted_average": weighted}


def plot_confusion_matrix_and_sources(
    overall_metrics: dict[str, Any],
    source_metrics: dict[str, dict[str, Any]],
    output_path: Path,
) -> None:
    """Save a two-panel figure: overall confusion matrix and source-wise metric comparison."""
    cm = np.asarray(overall_metrics["confusion_matrix"], dtype=np.int64)
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_pct = np.divide(cm, np.where(row_sums == 0, 1, row_sums)) * 100.0

    fig, (ax_cm, ax_src) = plt.subplots(
        1, 2, figsize=(12.5, 5.2), gridspec_kw={"width_ratios": [1.0, 1.35]}
    )

    im = ax_cm.imshow(cm_pct, interpolation="nearest", cmap="Blues", vmin=0, vmax=100)
    fig.colorbar(im, ax=ax_cm, fraction=0.046, pad=0.04, label="Row %")
    class_labels = ["Benign (0)", "Attack (1)"]
    ax_cm.set_xticks([0, 1], labels=class_labels)
    ax_cm.set_yticks([0, 1], labels=class_labels)
    ax_cm.set_xlabel("Predicted label")
    ax_cm.set_ylabel("True label")
    ax_cm.set_title(
        f"Validation Confusion Matrix (n={overall_metrics['n_samples']})\n"
        f"Acc={overall_metrics['accuracy']:.4f} | F1={overall_metrics['f1']:.4f} | "
        f"ROC-AUC={overall_metrics['roc_auc']:.4f}"
    )

    for i in range(2):
        for j in range(2):
            text_color = "white" if cm_pct[i, j] >= 55 else "#1a1a1a"
            ax_cm.text(
                j,
                i,
                f"{cm[i, j]}\n({cm_pct[i, j]:.1f}%)",
                ha="center",
                va="center",
                color=text_color,
                fontsize=11,
                fontweight="bold",
            )

    # Right panel: source-wise Precision / Recall / F1
    sources = list(source_metrics.keys())
    x = np.arange(len(sources))
    width = 0.25
    prec = [source_metrics[s]["precision"] or 0.0 for s in sources]
    rec = [source_metrics[s]["recall"] or 0.0 for s in sources]
    f1s = [source_metrics[s]["f1"] or 0.0 for s in sources]

    b1 = ax_src.bar(x - width, prec, width, label="Precision", color="#2b6cb0")
    b2 = ax_src.bar(x, rec, width, label="Recall", color="#dd6b20")
    b3 = ax_src.bar(x + width, f1s, width, label="F1", color="#2f855a")

    ax_src.set_ylim(0, 1.12)
    ax_src.set_xticks(
        x,
        labels=[f"{s}\n(n={source_metrics[s]['n_samples']})" for s in sources],
    )
    ax_src.set_ylabel("Score")
    ax_src.set_title("Source-Wise Validation Performance (Threshold = 0.5)")
    ax_src.grid(axis="y", linestyle="--", alpha=0.4)
    ax_src.legend(loc="lower right", frameon=True)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax_src.text(
                bar.get_x() + bar.get_width() / 2.0,
                h + 0.015,
                f"{h:.2f}",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )

    fig.suptitle(
        "WardenAI Phase 5 Baseline (TF-IDF Word+Char + Balanced Logistic Regression)",
        fontsize=12.5,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def evaluate_baseline(
    config_path: Path = DEFAULT_CONFIG_PATH,
    input_dir: Path | None = None,
    output_dir: Path | None = None,
    val_records: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    config = load_config(config_path)
    resolved_input_dir = input_dir or resolve_repo_path(config["input_dir"])
    resolved_output_dir = output_dir or resolve_repo_path(config["output_dir"])
    artifacts = config["artifacts"]

    model_path = resolved_output_dir / artifacts["baseline_model"]
    vec_path = resolved_output_dir / artifacts["tfidf_vectorizer"]
    val_path = resolved_input_dir / config["input_files"]["validation"]

    if not model_path.exists():
        raise FileNotFoundError(f"Missing baseline model artifact: {model_path}")
    if not vec_path.exists():
        raise FileNotFoundError(f"Missing TF-IDF vectorizer artifact: {vec_path}")
    if not val_path.exists():
        raise FileNotFoundError(f"Missing validation dataset: {val_path}")

    if val_records is None:
        val_records = load_jsonl_records(val_path)

    pipeline = joblib.load(model_path)
    standalone_vectorizer = joblib.load(vec_path)

    texts = [r["text"] for r in val_records]
    y_true = np.asarray([int(r["label"]) for r in val_records], dtype=np.int64)
    threshold = float(config["evaluation"]["decision_threshold"])

    # Verify standalone vectorizer stays consistent with the pipeline's vectorizer output shape.
    X_val_standalone = standalone_vectorizer.transform(texts)
    X_val_pipeline = pipeline.named_steps["tfidf"].transform(texts)
    if X_val_standalone.shape != X_val_pipeline.shape:
        raise RuntimeError(
            f"Standalone vectorizer shape {X_val_standalone.shape} != pipeline shape {X_val_pipeline.shape}"
        )

    y_prob = pipeline.predict_proba(texts)[:, 1]
    y_pred = (y_prob >= threshold).astype(np.int64)

    overall = compute_binary_metrics(y_true, y_pred, y_prob)

    # Also record threshold-free/default pipeline.predict parity check.
    y_pred_default = pipeline.predict(texts).astype(np.int64)
    predict_parity = bool(np.array_equal(y_pred, y_pred_default))

    validation_metrics: dict[str, Any] = {
        "project": config["project"],
        "phase": config["phase"],
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "split_evaluated": "validation",
        "test_split_evaluated": False,
        "decision_threshold": threshold,
        "threshold_tuned": False,
        "pipeline_predict_parity_at_0_5": predict_parity,
        "validation_file_sha256": sha256_file(val_path),
        "baseline_model_sha256": sha256_file(model_path),
        "metrics": overall,
    }

    # Source-wise metrics (representative `source` and all contributing `sources`)
    rep_sources = sorted({r["source"] for r in val_records})
    all_sources = sorted({src for r in val_records for src in r["sources"]})

    by_representative: dict[str, dict[str, Any]] = {}
    for src in rep_sources:
        idx = np.asarray([i for i, r in enumerate(val_records) if r["source"] == src], dtype=np.int64)
        src_metrics = compute_binary_metrics(y_true[idx], y_pred[idx], y_prob[idx])
        notes: list[str] = []
        if src_metrics["n_samples"] < 100:
            notes.append(f"Small validation slice (n={src_metrics['n_samples']}); interpret with caution.")
        pos_ratio = src_metrics["actual_counts"]["1"] / max(1, src_metrics["n_samples"])
        if pos_ratio < 0.15 or pos_ratio > 0.85:
            notes.append(
                f"Highly imbalanced slice (attack_ratio={pos_ratio:.3f}); accuracy alone can be misleading."
            )
        src_metrics["notes"] = notes
        by_representative[src] = src_metrics

    by_contributing: dict[str, dict[str, Any]] = {}
    for src in all_sources:
        idx = np.asarray([i for i, r in enumerate(val_records) if src in r["sources"]], dtype=np.int64)
        by_contributing[src] = compute_binary_metrics(y_true[idx], y_pred[idx], y_prob[idx])

    source_wise_metrics: dict[str, Any] = {
        "project": config["project"],
        "phase": config["phase"],
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "split_evaluated": "validation",
        "test_split_evaluated": False,
        "decision_threshold": threshold,
        "by_representative_source": by_representative,
        "aggregates_representative_source": _aggregate_source_metrics(by_representative),
        "by_all_contributing_sources": by_contributing,
        "aggregates_all_contributing_sources": _aggregate_source_metrics(by_contributing),
    }

    val_metrics_path = resolved_output_dir / artifacts["validation_metrics"]
    src_metrics_path = resolved_output_dir / artifacts["source_wise_metrics"]
    cm_path = resolved_output_dir / artifacts["confusion_matrix"]

    val_metrics_path.write_text(
        json.dumps(validation_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    src_metrics_path.write_text(
        json.dumps(source_wise_metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    plot_confusion_matrix_and_sources(overall, by_representative, cm_path)

    return validation_metrics, source_wise_metrics


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate WardenAI Phase 5 baseline on validation split.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--input-dir", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    val_metrics, src_metrics = evaluate_baseline(
        config_path=args.config,
        input_dir=args.input_dir,
        output_dir=args.output_dir,
    )
    m = val_metrics["metrics"]
    print("=" * 60)
    print("WARDENAI PHASE 5 VALIDATION EVALUATION COMPLETE")
    print("=" * 60)
    print(
        f"Overall (n={m['n_samples']}): "
        f"acc={m['accuracy']:.4f}, prec={m['precision']:.4f}, "
        f"rec={m['recall']:.4f}, f1={m['f1']:.4f}, roc_auc={m['roc_auc']:.4f}"
    )
    print(f"Confusion matrix [[tn, fp], [fn, tp]]: {m['confusion_matrix']}")
    for src, sm in src_metrics["by_representative_source"].items():
        auc_str = f"{sm['roc_auc']:.4f}" if sm["roc_auc"] is not None else "N/A"
        print(
            f"  - {src:12s} (n={sm['n_samples']:4d}): "
            f"acc={sm['accuracy']:.4f}, prec={sm['precision']:.4f}, "
            f"rec={sm['recall']:.4f}, f1={sm['f1']:.4f}, roc_auc={auc_str}"
        )


if __name__ == "__main__":
    main()
