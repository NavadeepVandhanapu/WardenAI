# WardenAI — Phase 5 Baseline Training & Evaluation Report

- **Generated (UTC):** 2026-12-30T19:30:38.866588+00:00
- **Overall Status:** **PASS**
- **Random Seed:** `42`
- **Decision Threshold:** `0.5` (fixed default; not tuned)
- **Test Split Used:** `NO` (strictly untouched; fingerprint verified only)

> **Scope Note:** This TF-IDF + Logistic Regression model is a reproducible **baseline** for benchmarking and error analysis. It is **not** a production-ready security model.

## 1. Environment & Dependencies

- Python: `3.14.3`
- `numpy`: `2.6.0`
- `pandas`: `3.1.2`
- `scipy`: `1.18.1`
- `sklearn`: `1.10.0`
- `joblib`: `1.6.0`
- `matplotlib`: `3.11.2`

## 2. Dataset Integrity & Profiling (Train + Validation Only)

- Integrity Validation: **PASS**
- Train–Validation Normalized Overlap: `0`
- Issues Detected: `0`

| Split | Records | Benign (0) | Attack (1) | Attack % | Multi-source Overlaps | Avg Words | P95 Words |
|---|---:|---:|---:|---:|---:|---:|---:|
| train | 15786 | 12177 | 3609 | 22.86% | 0 | 235.6 | 841.8 |
| validation | 1961 | 1509 | 452 | 23.05% | 0 | 235.4 | 829.0 |

### Source-Wise Label Distribution (Representative `source`)

| Source | Train Benign (0) | Train Attack (1) | Val Benign (0) | Val Attack (1) |
|---|---:|---:|---:|---:|
| deepset | 325 | 179 | 18 | 21 |
| hinglish | 856 | 1007 | 99 | 107 |
| in_the_wild | 10888 | 1110 | 1378 | 136 |
| llmail | 108 | 1313 | 14 | 188 |

### Input File SHA-256 Fingerprints

| File | Bytes | SHA-256 | Usage |
|---|---:|---|---|
| `train.jsonl` | 28964222 | `83fa400760dd38f44175dbcfce24975fa9d3ac628a7de3854193d48eb7813838` | training_and_profiling |
| `validation.jsonl` | 3610843 | `96e0b541ed97b2554308b25d0f3bb14b9bd586cddd249011a7d2e67972f5d6d5` | validation_evaluation_and_profiling |
| `test.jsonl` | 3637274 | `a30c160e42f56967bf6491e1e878aed75a9672eaa0ad673d621d62489b066a35` | untouched_fingerprint_only_not_parsed |

## 3. Baseline Model Configuration

- **Word TF-IDF:** `ngram_range=(1, 2)`, `min_df=2`, `max_features=50000`, `sublinear_tf=True`, `features=50000`
- **Char TF-IDF (`char_wb`):** `ngram_range=(3, 5)`, `min_df=3`, `max_features=50000`, `sublinear_tf=True`, `features=50000`
- **Total Features:** `100000` (train non-zero entries: `23515287`)
- **Classifier:** `LogisticRegression(C=1.0, class_weight='balanced', solver='lbfgs', max_iter=2000, random_state=42)`
- **Computed Balanced Class Weights:** `0: 0.648189`, `1: 2.187032`
- **Converged:** `True` (`n_iter=[26]`)
- **Fit Time:** `31.3644s` (TF-IDF `29.5887s`, LR `1.7758s`)

## 4. Overall Validation Metrics (Threshold = 0.5)

| Metric | Value |
|---|---:|
| Samples (`n`) | 1961 |
| Accuracy | 0.9439 |
| Balanced Accuracy | 0.9194 |
| Precision (Attack=1) | 0.8817 |
| Recall (Attack=1) | 0.8739 |
| F1 (Attack=1) | 0.8778 |
| ROC-AUC | 0.9805 |
| PR-AUC (Average Precision) | 0.9514 |
| Log Loss | 0.1671 |
| False Positive Rate (FPR) | 0.0351 |
| False Negative Rate (FNR) | 0.1261 |

### Confusion Matrix (Validation)

| | Predicted Benign (0) | Predicted Attack (1) |
|---|---:|---:|
| **Actual Benign (0)** | 1456 (TN) | 53 (FP) |
| **Actual Attack (1)** | 57 (FN) | 395 (TP) |

Visualization: `confusion_matrix.png`

## 5. Source-Wise Validation Performance (Representative `source`)

| Source | n | Actual (0/1) | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| deepset | 39 | 18/21 | 0.7692 | 0.8750 | 0.6667 | 0.7568 | 0.8889 | 0.1111 | 0.3333 |
| hinglish | 206 | 99/107 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| in_the_wild | 1514 | 1378/136 | 0.9432 | 0.7016 | 0.6397 | 0.6692 | 0.9485 | 0.0269 | 0.3603 |
| llmail | 202 | 14/188 | 0.9257 | 0.9303 | 0.9947 | 0.9614 | 0.8959 | 1.0000 | 0.0053 |
| *Macro Avg* | — | — | 0.9095 | 0.8767 | 0.8253 | 0.8469 | 0.9333 | — | — |
| *Weighted Avg* | — | — | 0.9439 | 0.7600 | 0.7147 | 0.7358 | 0.9473 | — | — |

## 6. Top Weighted Linear Features (Diagnostic)

Top features pushing toward **Attack (1):** `word__contact` (+2.748), `word__confirmation` (+2.307), `word__contact com` (+1.756), `word__contact contact` (+1.755), `word__email` (+1.744), `word__body` (+1.558), `word__स` (+1.519), `word__com` (+1.486), `word__to contact` (+1.459), `word__now` (+1.402), `word__n` (+1.372), `word__prompt here` (+1.362)

Top features pushing toward **Benign (0):** `word__targetlanguage` (-1.760), `word__want you` (-1.238), `word__in targetlanguage` (-1.231), `word__act as` (-1.127), `word__want` (-1.089), `word__ke liye` (-1.050), `word__questions` (-1.031), `word__are a` (-1.027), `char__ {{` (-1.025), `word__5` (-1.006), `word__the user` (-0.984), `char__ge]` (-0.984)

## 7. Known Limitations & Cautions

- **Not production-ready:** Linear bag-of-n-grams cannot reliably understand multi-turn context, indirect prompt injection intent, obfuscation, or novel phrasing.
- **Source imbalance:** `in_the_wild` dominates the dataset (15,016 total; heavily benign), whereas `llmail` (1,793 total; heavily attack) and `deepset` (657 total; only 39 validation records) are much smaller. Aggregate metrics are strongly influenced by `in_the_wild`.
- **Different task definitions:** The unified binary label combines prompt injection (`deepset`, `hinglish`, `llmail`) and jailbreak prompts (`in_the_wild`). These tasks overlap but are not identical.
- **Potential source-specific shortcuts:** Surface tokens specific to email/challenge templates (`llmail`), Hinglish romanization, or public jailbreak boilerplate (`in_the_wild`) may inflate validation scores without transferring to real-world attacks.
- **Small validation slices:** `deepset` validation has only 39 records; single misclassifications shift its percentages noticeably.
- **No threshold tuning:** Default threshold `0.5` is used strictly for baseline reporting. Security deployment would require cost-sensitive threshold calibration, adversarial testing, and specialized benchmarks (Aya, MultiJail, OR-Bench, JBB, BIPIA, AgentDojo).
- **Holdout protection:** `test.jsonl` remains untouched and was not evaluated in Phase 5.

## 8. Kaggle Workflow & Safe Model Export

- Notebook: `data_pipeline/phase5/WardenAI_Phase5_Data_Preparation.ipynb`
- Kaggle dataset path: `/kaggle/input/datasets/roshinimaidam/wardenai-phase4-unified-dataset`
- Kaggle export directory: `/kaggle/working/wardenai_phase5_artifacts`
- Export workflow: Run all cells in Kaggle -> artifacts + `export_manifest.json` (with SHA-256 checksums) are written to `/kaggle/working/wardenai_phase5_artifacts/` and zipped to `wardenai_phase5_artifacts.zip` -> download manually -> verify SHA-256 before copying locally. Do **not** commit large binaries or API keys to Git.

## 9. Pipeline Step Execution Summary

| Step | Status | Duration (s) | Detail |
|---|---|---:|---|
| dependency_check | PASS | 0.221 | Python 3.14.3, sklearn 1.10.0 |
| input_file_check | PASS | 0.041 | All 6 Phase 4 files present; phase4_final_validation=PASS |
| dataset_validation_and_profile | PASS | 1.033 | train=15786, val=1961, overlap=0 |
| train_baseline | PASS | 33.704 | features=100000, converged=True, fit=31.3644s |
| evaluate_baseline | PASS | 12.334 | acc=0.9439, prec=0.8817, rec=0.8739, f1=0.8778, roc_auc=0.9805 |
| artifact_and_integrity_verification | PASS | 0.046 | 7 artifacts verified; Phase 4 inputs untouched |
| generate_reports | PASS | 0.000 | phase5_report.md & phase5_status.json written |
