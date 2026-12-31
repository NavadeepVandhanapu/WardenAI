"""WardenAI Phase 5 Master Execution Script.

Runs the full Phase 5 pipeline end-to-end in strict order:
1. Dependency check
2. Input file & Phase 4 PASS check (captures SHA-256 fingerprints)
3. Dataset integrity validation & profiling (train + validation only)
4. Baseline training (TF-IDF word+char_wb + balanced Logistic Regression)
5. Validation evaluation, source-wise metrics & confusion matrix plot
6. Artifact integrity & untouched-input verification
7. Markdown report generation (phase5_report.md)
8. Status report generation (phase5_status.json)

Usage:
    python data_pipeline/phase5/run_phase5.py
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib
import importlib.util
import json
from pathlib import Path
import platform
import sys
import time
from typing import Any

# Ensure sibling modules are importable regardless of working directory.
PHASE5_DIR = Path(__file__).resolve().parent
if str(PHASE5_DIR) not in sys.path:
    sys.path.insert(0, str(PHASE5_DIR))

DEFAULT_CONFIG_PATH = PHASE5_DIR / "phase5_config.json"


def _fmt(val: float | None, digits: int = 4) -> str:
    return "N/A" if val is None else f"{val:.{digits}f}"


def check_dependencies() -> dict[str, Any]:
    required = ["numpy", "pandas", "scipy", "sklearn", "joblib", "matplotlib"]
    versions: dict[str, str | None] = {}
    missing: list[str] = []
    for pkg in required:
        if importlib.util.find_spec(pkg) is None:
            versions[pkg] = None
            missing.append(pkg)
        else:
            mod = importlib.import_module(pkg)
            versions[pkg] = getattr(mod, "__version__", "installed")
    if missing:
        raise RuntimeError(
            f"Missing required Python packages: {missing}. "
            f"Install them before running Phase 5."
        )
    return {"python": platform.python_version(), "packages": versions}


def generate_markdown_report(
    config: dict[str, Any],
    env_info: dict[str, Any],
    profile: dict[str, Any],
    train_meta: dict[str, Any],
    val_metrics: dict[str, Any],
    src_metrics: dict[str, Any],
    steps: list[dict[str, Any]],
    overall_status: str,
) -> str:
    m = val_metrics["metrics"]
    cm = m["confusion_matrix_counts"]
    tr = profile["splits"]["train"]
    va = profile["splits"]["validation"]
    top_pos = train_meta["top_features"]["top_attack_label_1"][:12]
    top_neg = train_meta["top_features"]["top_benign_label_0"][:12]

    lines = [
        "# WardenAI — Phase 5 Baseline Training & Evaluation Report",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Overall Status:** **{overall_status}**",
        f"- **Random Seed:** `{config['random_seed']}`",
        f"- **Decision Threshold:** `{val_metrics['decision_threshold']}` (fixed default; not tuned)",
        "- **Test Split Used:** `NO` (strictly untouched; fingerprint verified only)",
        "",
        "> **Scope Note:** This TF-IDF + Logistic Regression model is a reproducible **baseline** for benchmarking and error analysis. It is **not** a production-ready security model.",
        "",
        "## 1. Environment & Dependencies",
        "",
        f"- Python: `{env_info['python']}`",
    ]
    for pkg, ver in env_info["packages"].items():
        lines.append(f"- `{pkg}`: `{ver}`")

    lines.extend([
        "",
        "## 2. Dataset Integrity & Profiling (Train + Validation Only)",
        "",
        f"- Integrity Validation: **{profile['integrity_validation']['status']}**",
        f"- Train–Validation Normalized Overlap: `{profile['integrity_validation']['train_validation_normalized_overlap']}`",
        f"- Issues Detected: `{len(profile['integrity_validation']['issues'])}`",
        "",
        "| Split | Records | Benign (0) | Attack (1) | Attack % | Multi-source Overlaps | Avg Words | P95 Words |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| train | {tr['total_records']} | {tr['label_counts']['0']} | {tr['label_counts']['1']} | {tr['label_ratios']['1'] * 100:.2f}% | {tr['multi_source_overlap_records']} | {tr['text_length_words']['mean']:.1f} | {tr['text_length_words']['p95']:.1f} |",
        f"| validation | {va['total_records']} | {va['label_counts']['0']} | {va['label_counts']['1']} | {va['label_ratios']['1'] * 100:.2f}% | {va['multi_source_overlap_records']} | {va['text_length_words']['mean']:.1f} | {va['text_length_words']['p95']:.1f} |",
        "",
        "### Source-Wise Label Distribution (Representative `source`)",
        "",
        "| Source | Train Benign (0) | Train Attack (1) | Val Benign (0) | Val Attack (1) |",
        "|---|---:|---:|---:|---:|",
    ])
    all_srcs = sorted(set(tr["source_label_counts_representative"]) | set(va["source_label_counts_representative"]))
    for src in all_srcs:
        tc = tr["source_label_counts_representative"].get(src, {"0": 0, "1": 0})
        vc = va["source_label_counts_representative"].get(src, {"0": 0, "1": 0})
        lines.append(f"| {src} | {tc['0']} | {tc['1']} | {vc['0']} | {vc['1']} |")

    lines.extend([
        "",
        "### Input File SHA-256 Fingerprints",
        "",
        "| File | Bytes | SHA-256 | Usage |",
        "|---|---:|---|---|",
    ])
    for name, info in profile["input_file_fingerprints"].items():
        lines.append(f"| `{name}` | {info['bytes']} | `{info['sha256']}` | {info['used_for']} |")

    w_cfg = config["features"]["word_tfidf"]
    c_cfg = config["features"]["char_tfidf"]
    m_cfg = config["model"]
    lines.extend([
        "",
        "## 3. Baseline Model Configuration",
        "",
        f"- **Word TF-IDF:** `ngram_range={tuple(w_cfg['ngram_range'])}`, `min_df={w_cfg['min_df']}`, `max_features={w_cfg['max_features']}`, `sublinear_tf={w_cfg['sublinear_tf']}`, `features={train_meta['features']['word_feature_count']}`",
        f"- **Char TF-IDF (`char_wb`):** `ngram_range={tuple(c_cfg['ngram_range'])}`, `min_df={c_cfg['min_df']}`, `max_features={c_cfg['max_features']}`, `sublinear_tf={c_cfg['sublinear_tf']}`, `features={train_meta['features']['char_feature_count']}`",
        f"- **Total Features:** `{train_meta['features']['total_feature_count']}` (train non-zero entries: `{train_meta['features']['train_matrix_nnz']}`)",
        f"- **Classifier:** `LogisticRegression(C={m_cfg['C']}, class_weight='{m_cfg['class_weight']}', solver='{m_cfg['solver']}', max_iter={m_cfg['max_iter']}, random_state={m_cfg['random_state']})`",
        f"- **Computed Balanced Class Weights:** `0: {train_meta['computed_balanced_class_weights']['0']}`, `1: {train_meta['computed_balanced_class_weights']['1']}`",
        f"- **Converged:** `{train_meta['model']['converged']}` (`n_iter={train_meta['model']['n_iter']}`)",
        f"- **Fit Time:** `{train_meta['timing_seconds']['total_fit']}s` (TF-IDF `{train_meta['timing_seconds']['vectorize_fit_transform']}s`, LR `{train_meta['timing_seconds']['classifier_fit']}s`)",
        "",
        "## 4. Overall Validation Metrics (Threshold = 0.5)",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Samples (`n`) | {m['n_samples']} |",
        f"| Accuracy | {_fmt(m['accuracy'])} |",
        f"| Balanced Accuracy | {_fmt(m['balanced_accuracy'])} |",
        f"| Precision (Attack=1) | {_fmt(m['precision'])} |",
        f"| Recall (Attack=1) | {_fmt(m['recall'])} |",
        f"| F1 (Attack=1) | {_fmt(m['f1'])} |",
        f"| ROC-AUC | {_fmt(m['roc_auc'])} |",
        f"| PR-AUC (Average Precision) | {_fmt(m['pr_auc_average_precision'])} |",
        f"| Log Loss | {_fmt(m['log_loss'])} |",
        f"| False Positive Rate (FPR) | {_fmt(m['false_positive_rate'])} |",
        f"| False Negative Rate (FNR) | {_fmt(m['false_negative_rate'])} |",
        "",
        "### Confusion Matrix (Validation)",
        "",
        "| | Predicted Benign (0) | Predicted Attack (1) |",
        "|---|---:|---:|",
        f"| **Actual Benign (0)** | {cm['tn']} (TN) | {cm['fp']} (FP) |",
        f"| **Actual Attack (1)** | {cm['fn']} (FN) | {cm['tp']} (TP) |",
        "",
        f"Visualization: `{config['artifacts']['confusion_matrix']}`",
        "",
        "## 5. Source-Wise Validation Performance (Representative `source`)",
        "",
        "| Source | n | Actual (0/1) | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |",
        "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|",
    ])

    for src, sm in src_metrics["by_representative_source"].items():
        ac = f"{sm['actual_counts']['0']}/{sm['actual_counts']['1']}"
        lines.append(
            f"| {src} | {sm['n_samples']} | {ac} | {_fmt(sm['accuracy'])} | {_fmt(sm['precision'])} | "
            f"{_fmt(sm['recall'])} | {_fmt(sm['f1'])} | {_fmt(sm['roc_auc'])} | "
            f"{_fmt(sm['false_positive_rate'])} | {_fmt(sm['false_negative_rate'])} |"
        )
    agg = src_metrics["aggregates_representative_source"]
    lines.extend([
        f"| *Macro Avg* | — | — | {_fmt(agg['macro_average']['accuracy'])} | {_fmt(agg['macro_average']['precision'])} | "
        f"{_fmt(agg['macro_average']['recall'])} | {_fmt(agg['macro_average']['f1'])} | {_fmt(agg['macro_average']['roc_auc'])} | — | — |",
        f"| *Weighted Avg* | — | — | {_fmt(agg['sample_weighted_average']['accuracy'])} | {_fmt(agg['sample_weighted_average']['precision'])} | "
        f"{_fmt(agg['sample_weighted_average']['recall'])} | {_fmt(agg['sample_weighted_average']['f1'])} | {_fmt(agg['sample_weighted_average']['roc_auc'])} | — | — |",
        "",
        "## 6. Top Weighted Linear Features (Diagnostic)",
        "",
        "Top features pushing toward **Attack (1):** "
        + ", ".join(f"`{item['feature']}` ({item['weight']:+.3f})" for item in top_pos),
        "",
        "Top features pushing toward **Benign (0):** "
        + ", ".join(f"`{item['feature']}` ({item['weight']:+.3f})" for item in top_neg),
        "",
        "## 7. Known Limitations & Cautions",
        "",
        "- **Not production-ready:** Linear bag-of-n-grams cannot reliably understand multi-turn context, indirect prompt injection intent, obfuscation, or novel phrasing.",
        "- **Source imbalance:** `in_the_wild` dominates the dataset (15,016 total; heavily benign), whereas `llmail` (1,793 total; heavily attack) and `deepset` (657 total; only 39 validation records) are much smaller. Aggregate metrics are strongly influenced by `in_the_wild`.",
        "- **Different task definitions:** The unified binary label combines prompt injection (`deepset`, `hinglish`, `llmail`) and jailbreak prompts (`in_the_wild`). These tasks overlap but are not identical.",
        "- **Potential source-specific shortcuts:** Surface tokens specific to email/challenge templates (`llmail`), Hinglish romanization, or public jailbreak boilerplate (`in_the_wild`) may inflate validation scores without transferring to real-world attacks.",
        "- **Small validation slices:** `deepset` validation has only 39 records; single misclassifications shift its percentages noticeably.",
        "- **No threshold tuning:** Default threshold `0.5` is used strictly for baseline reporting. Security deployment would require cost-sensitive threshold calibration, adversarial testing, and specialized benchmarks (Aya, MultiJail, OR-Bench, JBB, BIPIA, AgentDojo).",
        "- **Holdout protection:** `test.jsonl` remains untouched and was not evaluated in Phase 5.",
        "",
        "## 8. Kaggle Workflow & Safe Model Export",
        "",
        f"- Notebook: `data_pipeline/phase5/{config['kaggle']['notebook_name']}.ipynb`",
        f"- Kaggle dataset path: `{config['kaggle']['dataset_dir']}`",
        f"- Kaggle export directory: `{config['kaggle']['export_dir']}`",
        "- Export workflow: Run all cells in Kaggle -> artifacts + `export_manifest.json` (with SHA-256 checksums) are written to `/kaggle/working/wardenai_phase5_artifacts/` and zipped to `wardenai_phase5_artifacts.zip` -> download manually -> verify SHA-256 before copying locally. Do **not** commit large binaries or API keys to Git.",
        "",
        "## 9. Pipeline Step Execution Summary",
        "",
        "| Step | Status | Duration (s) | Detail |",
        "|---|---|---:|---|",
    ])
    for step in steps:
        lines.append(
            f"| {step['name']} | {step['status']} | {step['duration_seconds']:.3f} | {step.get('detail', '')} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_phase5(
    config_path: Path = DEFAULT_CONFIG_PATH,
    input_dir: Path | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    from evaluate_baseline import evaluate_baseline
    from train_baseline import (
        load_config,
        resolve_repo_path,
        sha256_file,
        train_baseline,
        validate_and_profile_datasets,
    )

    config = load_config(config_path)
    resolved_input_dir = input_dir or resolve_repo_path(config["input_dir"])
    resolved_output_dir = output_dir or resolve_repo_path(config["output_dir"])
    resolved_output_dir.mkdir(parents=True, exist_ok=True)
    artifacts = config["artifacts"]

    steps: list[dict[str, Any]] = []
    overall_status = "PASS"
    failure_reason: str | None = None
    env_info: dict[str, Any] = {}
    profile: dict[str, Any] = {}
    train_meta: dict[str, Any] = {}
    val_metrics: dict[str, Any] = {}
    src_metrics: dict[str, Any] = {}
    baseline_input_hashes: dict[str, str] = {}

    def _run_step(name: str, fn: Any) -> Any:
        t0 = time.perf_counter()
        print(f"[PHASE 5] Running: {name} ...")
        try:
            result, detail = fn()
            dur = round(time.perf_counter() - t0, 4)
            steps.append({"name": name, "status": "PASS", "duration_seconds": dur, "detail": detail})
            print(f"[PHASE 5] PASS: {name} ({dur:.3f}s) — {detail}")
            return result
        except Exception as exc:
            dur = round(time.perf_counter() - t0, 4)
            steps.append({
                "name": name,
                "status": "FAIL",
                "duration_seconds": dur,
                "detail": str(exc),
            })
            print(f"[PHASE 5] FAIL: {name} ({dur:.3f}s) — {exc}", file=sys.stderr)
            raise

    t_start = time.perf_counter()
    try:
        # 1. Dependency check
        def step_deps() -> tuple[dict[str, Any], str]:
            info = check_dependencies()
            return info, f"Python {info['python']}, sklearn {info['packages']['sklearn']}"

        env_info = _run_step("dependency_check", step_deps)

        # 2. Input file & Phase 4 PASS check
        def step_inputs() -> tuple[dict[str, str], str]:
            required_keys = (
                "train",
                "validation",
                "test_untouched",
                "phase4_preparation_report",
                "phase4_final_validation",
                "dataset_schema",
            )
            missing = [
                str(resolved_input_dir / config["input_files"][k])
                for k in required_keys
                if not (resolved_input_dir / config["input_files"][k]).exists()
            ]
            if missing:
                raise FileNotFoundError(f"Missing required Phase 4 input files: {missing}")

            p4_val = json.loads(
                (resolved_input_dir / config["input_files"]["phase4_final_validation"]).read_text(
                    encoding="utf-8"
                )
            )
            if p4_val.get("status") != "PASS":
                raise RuntimeError(
                    f"Phase 4 final validation status is {p4_val.get('status')!r}, expected 'PASS'."
                )

            hashes = {
                k: sha256_file(resolved_input_dir / config["input_files"][k])
                for k in ("train", "validation", "test_untouched")
            }
            return hashes, "All 6 Phase 4 files present; phase4_final_validation=PASS"

        baseline_input_hashes = _run_step("input_file_check", step_inputs)

        # 3. Dataset validation & profiling (train + validation only)
        def step_validate() -> tuple[tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]], str]:
            tr, va, prof = validate_and_profile_datasets(
                config=config,
                input_dir=resolved_input_dir,
                output_dir=resolved_output_dir,
            )
            overlap = prof["integrity_validation"]["train_validation_normalized_overlap"]
            return (tr, va, prof), f"train={len(tr)}, val={len(va)}, overlap={overlap}"

        train_records, val_records, profile = _run_step("dataset_validation_and_profile", step_validate)

        # 4. Training
        def step_train() -> tuple[dict[str, Any], str]:
            meta = train_baseline(
                config_path=config_path,
                input_dir=resolved_input_dir,
                output_dir=resolved_output_dir,
                train_records=train_records,
                profile=profile,
            )
            return meta, (
                f"features={meta['features']['total_feature_count']}, "
                f"converged={meta['model']['converged']}, "
                f"fit={meta['timing_seconds']['total_fit']}s"
            )

        train_meta = _run_step("train_baseline", step_train)

        # 5. Validation evaluation
        def step_eval() -> tuple[tuple[dict[str, Any], dict[str, Any]], str]:
            vm, sm = evaluate_baseline(
                config_path=config_path,
                input_dir=resolved_input_dir,
                output_dir=resolved_output_dir,
                val_records=val_records,
            )
            m = vm["metrics"]
            return (vm, sm), (
                f"acc={m['accuracy']:.4f}, prec={m['precision']:.4f}, "
                f"rec={m['recall']:.4f}, f1={m['f1']:.4f}, roc_auc={m['roc_auc']:.4f}"
            )

        val_metrics, src_metrics = _run_step("evaluate_baseline", step_eval)

        # 6. Artifact & untouched-input verification
        def step_verify() -> tuple[dict[str, dict[str, Any]], str]:
            expected_now = [
                artifacts["baseline_model"],
                artifacts["tfidf_vectorizer"],
                artifacts["training_metadata"],
                artifacts["dataset_profile"],
                artifacts["validation_metrics"],
                artifacts["source_wise_metrics"],
                artifacts["confusion_matrix"],
            ]
            manifest: dict[str, dict[str, Any]] = {}
            for fname in expected_now:
                fpath = resolved_output_dir / fname
                if not fpath.exists() or fpath.stat().st_size == 0:
                    raise RuntimeError(f"Expected artifact missing or empty: {fpath}")
                manifest[fname] = {
                    "bytes": fpath.stat().st_size,
                    "sha256": sha256_file(fpath),
                }

            # Verify Phase 4 input files were NOT modified during Phase 5 execution.
            for k, old_hash in baseline_input_hashes.items():
                cur_hash = sha256_file(resolved_input_dir / config["input_files"][k])
                if cur_hash != old_hash:
                    raise RuntimeError(f"Input file {k} was modified during Phase 5!")

            return manifest, f"{len(manifest)} artifacts verified; Phase 4 inputs untouched"

        _run_step("artifact_and_integrity_verification", step_verify)

        # 7. Markdown report generation
        def step_report() -> tuple[Path, str]:
            md_path = resolved_output_dir / artifacts["markdown_report"]
            report_text = generate_markdown_report(
                config=config,
                env_info=env_info,
                profile=profile,
                train_meta=train_meta,
                val_metrics=val_metrics,
                src_metrics=src_metrics,
                steps=steps + [{
                    "name": "generate_reports",
                    "status": "PASS",
                    "duration_seconds": 0.0,
                    "detail": "phase5_report.md & phase5_status.json written",
                }],
                overall_status="PASS",
            )
            md_path.write_text(report_text, encoding="utf-8")
            return md_path, f"Wrote {md_path.name} ({md_path.stat().st_size} bytes)"

        _run_step("generate_reports", step_report)

    except Exception as exc:
        overall_status = "FAIL"
        failure_reason = str(exc)

    total_seconds = round(time.perf_counter() - t_start, 4)

    # Collect final artifact inventory (including phase5_report.md if created)
    artifact_inventory: dict[str, dict[str, Any]] = {}
    for key, fname in artifacts.items():
        if key == "status_report":
            continue
        fpath = resolved_output_dir / fname
        if fpath.exists():
            artifact_inventory[fname] = {
                "exists": True,
                "bytes": fpath.stat().st_size,
                "sha256": sha256_file(fpath),
            }
        else:
            artifact_inventory[fname] = {"exists": False}

    status_payload: dict[str, Any] = {
        "project": config["project"],
        "phase": "phase5",
        "status": overall_status,
        "failure_reason": failure_reason,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_duration_seconds": total_seconds,
        "random_seed": config["random_seed"],
        "test_split_used": False,
        "phase4_inputs_untouched": overall_status == "PASS",
        "environment": env_info,
        "validation_summary": val_metrics.get("metrics") if val_metrics else None,
        "steps": steps,
        "artifacts": artifact_inventory,
    }

    status_path = resolved_output_dir / artifacts["status_report"]
    status_path.write_text(
        json.dumps(status_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("=" * 60)
    print(f"WARDENAI PHASE 5 FINAL STATUS: {overall_status} ({total_seconds:.2f}s)")
    print(f"Status report: {status_path}")
    print("=" * 60)
    return status_payload


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run full WardenAI Phase 5 automation pipeline.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--input-dir", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    result = run_phase5(
        config_path=args.config,
        input_dir=args.input_dir,
        output_dir=args.output_dir,
    )
    sys.exit(0 if result["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
