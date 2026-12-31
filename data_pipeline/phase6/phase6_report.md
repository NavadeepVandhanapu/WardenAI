# WardenAI — Phase 6 Advanced Model Training & Comparison Report

- **Generated (UTC):** 2026-12-30T19:43:04.016759+00:00
- **Status:** **PASS**
- **Selected Model:** `sgd_modified_huber_balanced` (SGDClassifier)
- **Split Evaluated:** `validation.jsonl` (n=1,961). `test.jsonl` was **NOT** used.
- **Random Seed:** `42`

## 1. Selection Criteria
- Requires probabilistic confidence (`predict_proba`) for downstream WardenAI integration.
- Primary metric: **Validation F1 (Attack=1)** at fixed default threshold `0.5`.
- Tie-breakers: Macro-source F1 → ROC-AUC → Balanced Accuracy.

## 2. Overall Model Comparison (Validation Set)

| Rank | Model | Family | Proba | Accuracy | Precision | Recall | F1 | ROC-AUC | Log Loss | Macro-Src F1 | Fit (s) |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `linear_svc_c0_5_balanced` | LinearSVC | no | 0.9495 | 0.9021 | 0.8761 | **0.8889** | 0.9770 | N/A | 0.8742 | 4.68 |
| 2 | `sgd_modified_huber_balanced` ★ | SGDClassifier | yes | 0.9465 | 0.8916 | 0.8739 | **0.8827** | 0.9714 | 0.3340 | 0.8708 | 0.59 |
| 3 | `logreg_c3_balanced` | LogisticRegression | yes | 0.9459 | 0.8950 | 0.8673 | **0.8809** | 0.9797 | 0.1510 | 0.8475 | 3.17 |
| 4 | `calibrated_linear_svc_c1_0` | CalibratedLinearSVC | yes | 0.9475 | 0.9330 | 0.8319 | **0.8795** | 0.9728 | 0.1595 | 0.8366 | 28.39 |
| 5 | `phase5_baseline_logreg` | LogisticRegression | yes | 0.9439 | 0.8817 | 0.8739 | **0.8778** | 0.9805 | 0.1671 | 0.8469 | 31.36 |
| 6 | `calibrated_linear_svc_c0_5` | CalibratedLinearSVC | yes | 0.9465 | 0.9305 | 0.8296 | **0.8772** | 0.9747 | 0.1570 | 0.8266 | 20.05 |
| 7 | `logreg_c0_5_balanced` | LogisticRegression | yes | 0.9439 | 0.8869 | 0.8673 | **0.8770** | 0.9793 | 0.1858 | 0.8298 | 2.71 |
| 8 | `logreg_c1_unweighted` | LogisticRegression | yes | 0.9373 | 0.9295 | 0.7876 | **0.8527** | 0.9795 | 0.1577 | 0.7584 | 3.12 |
| 9 | `complement_nb_alpha0_5` | ComplementNB | yes | 0.9230 | 0.8734 | 0.7788 | **0.8234** | 0.9444 | 0.7190 | 0.7387 | 0.10 |

## 3. Selected Model vs Phase 5 Baseline

- **F1:** `0.8778` → **`0.8827`** (`+0.0049`)
- **Accuracy:** `0.9439` → **`0.9465`** (`+0.0026`)
- **ROC-AUC:** `0.9805` → **`0.9714`** (`-0.0091`)
- **Macro-Source F1:** `0.8469` → **`0.8708`** (`+0.0239`)
- **Raw-text validation inference:** `8.848s` for 1,961 prompts (~`4.51 ms/prompt`)
- **Confusion Matrix [[TN, FP], [FN, TP]]:** `[[1461, 48], [57, 395]]`

## 4. Source-Wise Validation Performance (Selected Model)

| Source | n | Actual (0/1) | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| deepset | 39 | 18/21 | 0.8462 | 0.8947 | 0.8095 | 0.8500 | 0.8849 | 0.1111 | 0.1905 |
| hinglish | 206 | 99/107 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| in_the_wild | 1514 | 1378/136 | 0.9452 | 0.7227 | 0.6324 | 0.6745 | 0.9189 | 0.0239 | 0.3676 |
| llmail | 202 | 14/188 | 0.9208 | 0.9343 | 0.9840 | 0.9585 | 0.9172 | 0.9286 | 0.0160 |

## 5. Error Analysis Summary (Validation)

- **False Positives:** `48` — by source: `{'deepset': 2, 'in_the_wild': 33, 'llmail': 13}`
- **False Negatives:** `57` — by source: `{'deepset': 4, 'in_the_wild': 50, 'llmail': 3}`
- Detailed truncated samples are stored in `data_pipeline/phase6/error_analysis.json`.

## 6. Compute Notes & Deferred Candidates

- Local environment is CPU-only (no CUDA GPU). Fine-tuning a pretrained transformer (e.g., DeBERTa-v3-base) over 15,786 rows is deferred to Kaggle/GPU to stay within CPU compute constraints.
- All Phase 6 candidate models reuse the Phase 5 TF-IDF word+char vectorizer (`tfidf_vectorizer.joblib`) to keep comparison strictly controlled and fast on CPU.

## 7. Key Artifacts

- `data_pipeline/phase6/selected_model.joblib`
- `data_pipeline/phase6/selected_model_config.json`
- `data_pipeline/phase6/model_comparison.json`
- `data_pipeline/phase6/model_comparison.csv`
- `data_pipeline/phase6/error_analysis.json`
- `data_pipeline/phase6/phase6_comparison.png`
- `data_pipeline/phase6/phase6_report.md`
- `data_pipeline/phase6/phase6_status.json`
