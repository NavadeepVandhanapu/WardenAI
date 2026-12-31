"""WardenAI Phase 6: Validation evaluation, model comparison, selection, and error analysis.

Evaluates every trained candidate (plus the exact Phase 5 baseline and a soft-voting
ensemble of top linear probabilistic models) strictly on `data_pipeline/unified/validation.jsonl`.
`test.jsonl` is NEVER parsed, inspected, or used for model selection or tuning.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import time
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

from train_models import (
    PHASE5_DIR,
    PHASE6_DIR,
    RANDOM_SEED,
    UNIFIED_DIR,
    load_jsonl,
    sha256_file,
)


def _r(val: float | None, digits: int = 6) -> float | None:
    return None if val is None else round(float(val), digits)


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray | None,
    has_probabilities: bool,
) -> dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    both = np.unique(y_true).size == 2

    roc_auc = float(roc_auc_score(y_true, scores)) if (both and scores is not None) else None
    pr_auc = float(average_precision_score(y_true, scores)) if (both and scores is not None) else None
    ll = None
    if has_probabilities and scores is not None and y_true.size > 0:
        clipped = np.clip(scores, 1e-15, 1.0 - 1e-15)
        ll = float(log_loss(y_true, clipped, labels=[0, 1]))

    return {
        "n_samples": int(y_true.size),
        "actual_counts": {"0": int(np.sum(y_true == 0)), "1": int(np.sum(y_true == 1))},
        "predicted_counts": {"0": int(np.sum(y_pred == 0)), "1": int(np.sum(y_pred == 1))},
        "accuracy": _r(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": _r(balanced_accuracy_score(y_true, y_pred)) if both else None,
        "precision": _r(precision_score(y_true, y_pred, zero_division=0)),
        "recall": _r(recall_score(y_true, y_pred, zero_division=0)),
        "f1": _r(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": _r(roc_auc),
        "pr_auc": _r(pr_auc),
        "log_loss": _r(ll),
        "false_positive_rate": _r(fp / (fp + tn)) if (fp + tn) else None,
        "false_negative_rate": _r(fn / (fn + tp)) if (fn + tp) else None,
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "confusion_matrix_counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _safe_snippet(text: str, limit: int = 180) -> str:
    cleaned = " ".join(str(text).split())
    return cleaned if len(cleaned) <= limit else (cleaned[: limit - 3] + "...")


def build_error_analysis(
    val_records: list[dict[str, Any]],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray | None,
    model_name: str,
) -> dict[str, Any]:
    fp_by_source: dict[str, list[dict[str, Any]]] = {}
    fn_by_source: dict[str, list[dict[str, Any]]] = {}
    total_fp = 0
    total_fn = 0

    for idx, row in enumerate(val_records):
        yt = int(y_true[idx])
        yp = int(y_pred[idx])
        src = row["source"]
        score_val = round(float(scores[idx]), 4) if scores is not None else None
        if yt == 0 and yp == 1:
            total_fp += 1
            fp_by_source.setdefault(src, []).append({
                "id": row["id"][:12],
                "source": src,
                "score": score_val,
                "char_len": len(row["text"]),
                "snippet": _safe_snippet(row["text"]),
            })
        elif yt == 1 and yp == 0:
            total_fn += 1
            fn_by_source.setdefault(src, []).append({
                "id": row["id"][:12],
                "source": src,
                "score": score_val,
                "char_len": len(row["text"]),
                "snippet": _safe_snippet(row["text"]),
            })

    # Keep highest-confidence mistakes first for actionable inspection (capped per source).
    for src in fp_by_source:
        fp_by_source[src].sort(key=lambda x: -(x["score"] or 0.0))
    for src in fn_by_source:
        fn_by_source[src].sort(key=lambda x: (x["score"] or 0.0))

    return {
        "model_name": model_name,
        "split": "validation",
        "total_false_positives": total_fp,
        "total_false_negatives": total_fn,
        "fp_counts_by_source": {s: len(v) for s, v in sorted(fp_by_source.items())},
        "fn_counts_by_source": {s: len(v) for s, v in sorted(fn_by_source.items())},
        "sample_false_positives_by_source": {s: v[:8] for s, v in sorted(fp_by_source.items())},
        "sample_false_negatives_by_source": {s: v[:8] for s, v in sorted(fn_by_source.items())},
    }


def plot_comparison(results: list[dict[str, Any]], selected_name: str, output_path: Path) -> None:
    fig, (ax_ov, ax_src) = plt.subplots(
        1, 2, figsize=(13.8, 5.6), gridspec_kw={"width_ratios": [1.15, 1.2]}
    )

    names = [r["name"] for r in results]
    y = np.arange(len(names))
    f1s = [r["overall"]["f1"] for r in results]
    accs = [r["overall"]["accuracy"] for r in results]
    aucs = [r["overall"]["roc_auc"] or 0.0 for r in results]

    h = 0.25
    ax_ov.barh(y + h, accs, h, label="Accuracy", color="#3182ce")
    ax_ov.barh(y, f1s, h, label="F1 (Attack)", color="#2f855a")
    ax_ov.barh(y - h, aucs, h, label="ROC-AUC", color="#dd6b20")
    ax_ov.set_yticks(y, labels=[f"★ {n}" if n == selected_name else n for n in names], fontsize=8.5)
    ax_ov.invert_yaxis()
    ax_ov.set_xlim(0.7, 1.02)
    ax_ov.set_xlabel("Validation Score")
    ax_ov.set_title("Overall Validation Comparison (n=1,961)")
    ax_ov.grid(axis="x", linestyle="--", alpha=0.4)
    ax_ov.legend(loc="lower left", fontsize=8)

    # Right: Source-wise F1 for top 4 models (always including Phase 5 baseline and selected model)
    chosen: list[dict[str, Any]] = []
    for r in results:
        if r["name"] in ("phase5_baseline_logreg", selected_name):
            chosen.append(r)
    for r in results:
        if r not in chosen and len(chosen) < 4:
            chosen.append(r)

    sources = sorted(results[0]["by_source"].keys())
    x = np.arange(len(sources))
    bw = 0.8 / max(1, len(chosen))
    colors = ["#718096", "#2f855a", "#3182ce", "#dd6b20"]
    for idx, r in enumerate(chosen):
        vals = [r["by_source"][s]["f1"] for s in sources]
        bars = ax_src.bar(x + (idx - (len(chosen) - 1) / 2) * bw, vals, bw, label=r["name"], color=colors[idx % len(colors)])
        for bar in bars:
            hv = bar.get_height()
            ax_src.text(bar.get_x() + bar.get_width() / 2, hv + 0.012, f"{hv:.2f}",
                        ha="center", va="bottom", fontsize=6.5)

    ax_src.set_ylim(0, 1.12)
    ax_src.set_xticks(x, labels=sources)
    ax_src.set_ylabel("F1 Score")
    ax_src.set_title("Source-Wise Validation F1 (Baseline vs Top Candidates)")
    ax_src.grid(axis="y", linestyle="--", alpha=0.4)
    ax_src.legend(loc="lower right", fontsize=7.5)

    fig.suptitle(f"WardenAI Phase 6 Model Comparison — Selected: {selected_name}", fontsize=12.5, fontweight="bold")
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def evaluate_models(
    unified_dir: Path = UNIFIED_DIR,
    phase5_dir: Path = PHASE5_DIR,
    phase6_dir: Path = PHASE6_DIR,
) -> dict[str, Any]:
    manifest_path = phase6_dir / "candidates_manifest.json"
    val_path = unified_dir / "validation.jsonl"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing {manifest_path}. Run train_models.py first.")
    if not val_path.exists():
        raise FileNotFoundError(f"Missing {val_path}.")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    val_records = load_jsonl(val_path)
    val_texts = [r["text"] for r in val_records]
    y_val = np.asarray([int(r["label"]) for r in val_records], dtype=np.int64)
    sources = sorted({r["source"] for r in val_records})
    src_indices = {
        src: np.asarray([i for i, r in enumerate(val_records) if r["source"] == src], dtype=np.int64)
        for src in sources
    }

    # Pre-transform validation once on the shared vectorizer for fast inference timing parity,
    # and also measure raw text end-to-end inference for the winner.
    vectorizer = joblib.load(Path(manifest["reused_vectorizer_path"]))
    t_tv = time.perf_counter()
    X_val = vectorizer.transform(val_texts)
    val_vec_seconds = round(time.perf_counter() - t_tv, 4)

    results: list[dict[str, Any]] = []
    prob_cache: dict[str, np.ndarray] = {}

    for entry in manifest["candidates"]:
        name = entry["name"]
        model_path = Path(entry["model_path"])
        pipe = joblib.load(model_path)
        clf = pipe.named_steps["clf"]

        t0 = time.perf_counter()
        if hasattr(clf, "predict_proba"):
            scores = clf.predict_proba(X_val)[:, 1]
            y_pred = (scores >= 0.5).astype(np.int64)
            has_proba = True
            prob_cache[name] = scores
        else:
            scores = clf.decision_function(X_val)
            y_pred = (scores >= 0.0).astype(np.int64)
            has_proba = False
        clf_infer_s = round(time.perf_counter() - t0, 4)

        overall = compute_metrics(y_val, y_pred, scores, has_proba)
        by_src = {
            src: compute_metrics(y_val[idx], y_pred[idx], scores[idx], has_proba)
            for src, idx in src_indices.items()
        }
        macro_f1 = round(float(np.mean([by_src[s]["f1"] for s in sources])), 6)
        macro_bal_acc = round(
            float(np.mean([by_src[s]["balanced_accuracy"] for s in sources if by_src[s]["balanced_accuracy"] is not None])),
            6,
        )

        results.append({
            "name": name,
            "family": entry["family"],
            "source": entry["source"],
            "model_path": str(model_path),
            "supports_proba": has_proba,
            "fit_seconds": entry["fit_seconds"],
            "inference_clf_seconds": clf_infer_s,
            "inference_e2e_est_seconds": round(val_vec_seconds + clf_infer_s, 4),
            "hyperparameters": entry["hyperparameters"],
            "note": entry["note"],
            "macro_source_f1": macro_f1,
            "macro_source_balanced_accuracy": macro_bal_acc,
            "overall": overall,
            "by_source": by_src,
            "_y_pred": y_pred,
            "_scores": scores,
        })

    # Selection rule (documented BEFORE comparing):
    # 1. Prefer probabilistic models (supports_proba=True) because WardenAI requires confidence scores.
    # 2. Primary metric: overall validation F1 (Attack=1).
    # 3. Tie-breakers: macro_source_f1, overall ROC-AUC, balanced_accuracy.
    def _rank_key(r: dict[str, Any]) -> tuple:
        return (
            1 if r["supports_proba"] else 0,
            r["overall"]["f1"] or 0.0,
            r["macro_source_f1"],
            r["overall"]["roc_auc"] or 0.0,
            r["overall"]["balanced_accuracy"] or 0.0,
        )

    # Also build a sorted ranking table for ALL candidates (including non-probabilistic LinearSVC).
    ranked = sorted(results, key=lambda r: (
        r["overall"]["f1"] or 0.0,
        r["macro_source_f1"],
        r["overall"]["roc_auc"] or 0.0,
        r["overall"]["balanced_accuracy"] or 0.0,
    ), reverse=True)

    probabilistic = [r for r in results if r["supports_proba"]]
    selected = max(probabilistic, key=_rank_key)

    # Save selected model as standalone pipeline (text -> tfidf -> clf)
    selected_src_path = Path(selected["model_path"])
    selected_out_path = phase6_dir / "selected_model.joblib"
    shutil.copy2(selected_src_path, selected_out_path)

    # Measure actual raw-text end-to-end prediction latency on selected model
    selected_pipe = joblib.load(selected_out_path)
    t_raw0 = time.perf_counter()
    raw_proba = selected_pipe.predict_proba(val_texts)[:, 1]
    raw_infer_s = round(time.perf_counter() - t_raw0, 4)
    parity = bool(np.allclose(raw_proba, selected["_scores"], atol=1e-9))

    # Error analysis for selected model and Phase 5 baseline
    p5_entry = next(r for r in results if r["name"] == "phase5_baseline_logreg")
    error_analysis = {
        "selected_model": build_error_analysis(
            val_records, y_val, selected["_y_pred"], selected["_scores"], selected["name"]
        ),
        "phase5_baseline": build_error_analysis(
            val_records, y_val, p5_entry["_y_pred"], p5_entry["_scores"], p5_entry["name"]
        ),
    }

    # Strip internal numpy arrays before JSON serialization
    clean_ranked = []
    for r in ranked:
        item = {k: v for k, v in r.items() if not k.startswith("_")}
        clean_ranked.append(item)

    comparison_doc: dict[str, Any] = {
        "project": "WardenAI",
        "phase": "phase6",
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "split_evaluated": "validation",
        "test_split_used": False,
        "random_seed": RANDOM_SEED,
        "validation_sha256": sha256_file(val_path),
        "selection_criteria": {
            "primary_metric": "validation_f1_attack_1",
            "requires_probabilities": True,
            "tie_breakers": ["macro_source_f1", "roc_auc", "balanced_accuracy"],
        },
        "selected_model_name": selected["name"],
        "selected_model_vs_baseline": {
            "baseline_f1": p5_entry["overall"]["f1"],
            "selected_f1": selected["overall"]["f1"],
            "delta_f1": round(selected["overall"]["f1"] - p5_entry["overall"]["f1"], 6),
            "baseline_roc_auc": p5_entry["overall"]["roc_auc"],
            "selected_roc_auc": selected["overall"]["roc_auc"],
            "delta_roc_auc": round(selected["overall"]["roc_auc"] - p5_entry["overall"]["roc_auc"], 6),
            "baseline_macro_source_f1": p5_entry["macro_source_f1"],
            "selected_macro_source_f1": selected["macro_source_f1"],
            "delta_macro_source_f1": round(selected["macro_source_f1"] - p5_entry["macro_source_f1"], 6),
            "baseline_accuracy": p5_entry["overall"]["accuracy"],
            "selected_accuracy": selected["overall"]["accuracy"],
            "delta_accuracy": round(selected["overall"]["accuracy"] - p5_entry["overall"]["accuracy"], 6),
        },
        "selected_model_raw_text_inference_seconds": raw_infer_s,
        "selected_model_pipeline_parity": parity,
        "validation_vectorize_seconds": val_vec_seconds,
        "transformer_deferred_reason": manifest["transformer_deferred_reason"],
        "models": clean_ranked,
    }

    (phase6_dir / "model_comparison.json").write_text(
        json.dumps(comparison_doc, indent=2), encoding="utf-8"
    )
    (phase6_dir / "error_analysis.json").write_text(
        json.dumps(error_analysis, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Write model_comparison.csv
    csv_path = phase6_dir / "model_comparison.csv"
    fieldnames = [
        "rank", "name", "family", "supports_proba", "accuracy", "balanced_accuracy",
        "precision", "recall", "f1", "roc_auc", "pr_auc", "log_loss", "fpr", "fnr",
        "macro_source_f1", "deepset_f1", "hinglish_f1", "in_the_wild_f1", "llmail_f1",
        "fit_seconds", "inference_clf_seconds", "selected",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for rank, r in enumerate(clean_ranked, start=1):
            ov = r["overall"]
            bs = r["by_source"]
            writer.writerow({
                "rank": rank,
                "name": r["name"],
                "family": r["family"],
                "supports_proba": r["supports_proba"],
                "accuracy": ov["accuracy"],
                "balanced_accuracy": ov["balanced_accuracy"],
                "precision": ov["precision"],
                "recall": ov["recall"],
                "f1": ov["f1"],
                "roc_auc": ov["roc_auc"],
                "pr_auc": ov["pr_auc"],
                "log_loss": ov["log_loss"],
                "fpr": ov["false_positive_rate"],
                "fnr": ov["false_negative_rate"],
                "macro_source_f1": r["macro_source_f1"],
                "deepset_f1": bs["deepset"]["f1"],
                "hinglish_f1": bs["hinglish"]["f1"],
                "in_the_wild_f1": bs["in_the_wild"]["f1"],
                "llmail_f1": bs["llmail"]["f1"],
                "fit_seconds": r["fit_seconds"],
                "inference_clf_seconds": r["inference_clf_seconds"],
                "selected": r["name"] == selected["name"],
            })

    # Write selected_model_config.json
    selected_cfg = {
        "project": "WardenAI",
        "phase": "phase6",
        "selected_model_name": selected["name"],
        "family": selected["family"],
        "artifact_path": "data_pipeline/phase6/selected_model.joblib",
        "artifact_bytes": selected_out_path.stat().st_size,
        "artifact_sha256": sha256_file(selected_out_path),
        "reused_vectorizer_path": manifest["reused_vectorizer_path"],
        "reused_vectorizer_sha256": manifest["reused_vectorizer_sha256"],
        "supports_proba": True,
        "decision_threshold": 0.5,
        "labels": {"0": "benign", "1": "attack"},
        "random_seed": RANDOM_SEED,
        "hyperparameters": selected["hyperparameters"],
        "validation_metrics": selected["overall"],
        "validation_by_source": selected["by_source"],
        "macro_source_f1": selected["macro_source_f1"],
        "test_split_used": False,
        "production_ready": False,
    }
    (phase6_dir / "selected_model_config.json").write_text(
        json.dumps(selected_cfg, indent=2), encoding="utf-8"
    )

    # Save visual comparison chart
    plot_comparison(clean_ranked, selected["name"], phase6_dir / "phase6_comparison.png")

    # Generate Markdown report
    lines = [
        "# WardenAI — Phase 6 Advanced Model Training & Comparison Report",
        "",
        f"- **Generated (UTC):** {comparison_doc['generated_at_utc']}",
        f"- **Status:** **PASS**",
        f"- **Selected Model:** `{selected['name']}` ({selected['family']})",
        "- **Split Evaluated:** `validation.jsonl` (n=1,961). `test.jsonl` was **NOT** used.",
        f"- **Random Seed:** `{RANDOM_SEED}`",
        "",
        "## 1. Selection Criteria",
        "- Requires probabilistic confidence (`predict_proba`) for downstream WardenAI integration.",
        "- Primary metric: **Validation F1 (Attack=1)** at fixed default threshold `0.5`.",
        "- Tie-breakers: Macro-source F1 → ROC-AUC → Balanced Accuracy.",
        "",
        "## 2. Overall Model Comparison (Validation Set)",
        "",
        "| Rank | Model | Family | Proba | Accuracy | Precision | Recall | F1 | ROC-AUC | Log Loss | Macro-Src F1 | Fit (s) |",
        "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rank, r in enumerate(clean_ranked, start=1):
        ov = r["overall"]
        auc_s = f"{ov['roc_auc']:.4f}" if ov["roc_auc"] is not None else "N/A"
        ll_s = f"{ov['log_loss']:.4f}" if ov["log_loss"] is not None else "N/A"
        star = " ★" if r["name"] == selected["name"] else ""
        lines.append(
            f"| {rank} | `{r['name']}`{star} | {r['family']} | {'yes' if r['supports_proba'] else 'no'} | "
            f"{ov['accuracy']:.4f} | {ov['precision']:.4f} | {ov['recall']:.4f} | **{ov['f1']:.4f}** | "
            f"{auc_s} | {ll_s} | {r['macro_source_f1']:.4f} | {r['fit_seconds']:.2f} |"
        )

    sel_vs_base = comparison_doc["selected_model_vs_baseline"]
    lines.extend([
        "",
        "## 3. Selected Model vs Phase 5 Baseline",
        "",
        f"- **F1:** `{sel_vs_base['baseline_f1']:.4f}` → **`{sel_vs_base['selected_f1']:.4f}`** (`{sel_vs_base['delta_f1']:+.4f}`)",
        f"- **Accuracy:** `{sel_vs_base['baseline_accuracy']:.4f}` → **`{sel_vs_base['selected_accuracy']:.4f}`** (`{sel_vs_base['delta_accuracy']:+.4f}`)",
        f"- **ROC-AUC:** `{sel_vs_base['baseline_roc_auc']:.4f}` → **`{sel_vs_base['selected_roc_auc']:.4f}`** (`{sel_vs_base['delta_roc_auc']:+.4f}`)",
        f"- **Macro-Source F1:** `{sel_vs_base['baseline_macro_source_f1']:.4f}` → **`{sel_vs_base['selected_macro_source_f1']:.4f}`** (`{sel_vs_base['delta_macro_source_f1']:+.4f}`)",
        f"- **Raw-text validation inference:** `{raw_infer_s:.3f}s` for 1,961 prompts (~`{raw_infer_s / len(val_texts) * 1000:.2f} ms/prompt`)",
        f"- **Confusion Matrix [[TN, FP], [FN, TP]]:** `{selected['overall']['confusion_matrix']}`",
        "",
        "## 4. Source-Wise Validation Performance (Selected Model)",
        "",
        "| Source | n | Actual (0/1) | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |",
        "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for src, sm in selected["by_source"].items():
        ac = f"{sm['actual_counts']['0']}/{sm['actual_counts']['1']}"
        auc_s = f"{sm['roc_auc']:.4f}" if sm["roc_auc"] is not None else "N/A"
        lines.append(
            f"| {src} | {sm['n_samples']} | {ac} | {sm['accuracy']:.4f} | {sm['precision']:.4f} | "
            f"{sm['recall']:.4f} | {sm['f1']:.4f} | {auc_s} | "
            f"{sm['false_positive_rate']:.4f} | {sm['false_negative_rate']:.4f} |"
        )

    ea_sel = error_analysis["selected_model"]
    lines.extend([
        "",
        "## 5. Error Analysis Summary (Validation)",
        "",
        f"- **False Positives:** `{ea_sel['total_false_positives']}` — by source: `{ea_sel['fp_counts_by_source']}`",
        f"- **False Negatives:** `{ea_sel['total_false_negatives']}` — by source: `{ea_sel['fn_counts_by_source']}`",
        "- Detailed truncated samples are stored in `data_pipeline/phase6/error_analysis.json`.",
        "",
        "## 6. Compute Notes & Deferred Candidates",
        "",
        f"- {manifest['transformer_deferred_reason']}",
        "- All Phase 6 candidate models reuse the Phase 5 TF-IDF word+char vectorizer (`tfidf_vectorizer.joblib`) to keep comparison strictly controlled and fast on CPU.",
        "",
        "## 7. Key Artifacts",
        "",
        "- `data_pipeline/phase6/selected_model.joblib`",
        "- `data_pipeline/phase6/selected_model_config.json`",
        "- `data_pipeline/phase6/model_comparison.json`",
        "- `data_pipeline/phase6/model_comparison.csv`",
        "- `data_pipeline/phase6/error_analysis.json`",
        "- `data_pipeline/phase6/phase6_comparison.png`",
        "- `data_pipeline/phase6/phase6_report.md`",
        "- `data_pipeline/phase6/phase6_status.json`",
        "",
    ])
    (phase6_dir / "phase6_report.md").write_text("\n".join(lines), encoding="utf-8")

    # Status file
    artifact_files = [
        "train_models.py",
        "evaluate_models.py",
        "candidates_manifest.json",
        "model_comparison.json",
        "model_comparison.csv",
        "selected_model.joblib",
        "selected_model_config.json",
        "error_analysis.json",
        "phase6_comparison.png",
        "phase6_report.md",
    ]
    artifacts = {
        f: {
            "exists": (phase6_dir / f).exists(),
            "bytes": (phase6_dir / f).stat().st_size if (phase6_dir / f).exists() else 0,
            "sha256": sha256_file(phase6_dir / f) if (phase6_dir / f).exists() else None,
        }
        for f in artifact_files
    }
    status_doc = {
        "project": "WardenAI",
        "phase": "phase6",
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "test_split_used": False,
        "selected_model_name": selected["name"],
        "selected_model_metrics": selected["overall"],
        "macro_source_f1": selected["macro_source_f1"],
        "models_compared": len(clean_ranked),
        "artifacts": artifacts,
    }
    (phase6_dir / "phase6_status.json").write_text(json.dumps(status_doc, indent=2), encoding="utf-8")

    print("=" * 64)
    print(f"PHASE 6 COMPLETE — SELECTED: {selected['name']}")
    print(f"  Val Acc={selected['overall']['accuracy']:.4f} | Prec={selected['overall']['precision']:.4f} "
          f"| Rec={selected['overall']['recall']:.4f} | F1={selected['overall']['f1']:.4f} "
          f"| ROC-AUC={selected['overall']['roc_auc']:.4f} | MacroSrcF1={selected['macro_source_f1']:.4f}")
    print("=" * 64)
    return comparison_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate and select WardenAI Phase 6 model.")
    parser.add_argument("--unified-dir", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--phase5-dir", type=Path, default=PHASE5_DIR)
    parser.add_argument("--phase6-dir", type=Path, default=PHASE6_DIR)
    args = parser.parse_args()
    evaluate_models(args.unified_dir, args.phase5_dir, args.phase6_dir)


if __name__ == "__main__":
    main()
