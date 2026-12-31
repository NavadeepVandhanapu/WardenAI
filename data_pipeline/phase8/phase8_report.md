# WardenAI — Phase 8 Integration, Final Testing & Held-Out Evaluation Report

- **Generated (UTC):** 2026-12-30T20:18:18.370985+00:00
- **Phase 8 Status:** **PASS**
- **Integrated Model:** `sgd_modified_huber_balanced` (`data_pipeline/phase6/selected_model.joblib`)
- **Integration Validation:** **PASS**
- **Standalone Guard/Classifier Tests:** **PASS** (`178 passed in 21.24s`)
- **Full Pytest Suite:** **PASS** (`419 passed in 95.08s`; zero failures)

## 1. Validation vs Final Held-Out Test Metrics (Kept Strictly Separate)

| Split | n | Accuracy | Balanced Acc | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Validation** (Phase 6 selection) | 1961 | 0.9465 | 0.9210 | 0.8916 | 0.8739 | **0.8827** | 0.9714 | 0.0318 | 0.1261 |
| **Held-Out Test** (Phase 8 final, run once) | 2122 | 0.8926 | 0.8244 | 0.8598 | 0.6866 | **0.7635** | 0.9427 | 0.0378 | 0.3134 |

Held-out test confusion matrix `[[TN, FP], [FN, TP]]`: `[[1526, 60], [168, 368]]`  
Raw-text inference time on 2,122 test prompts: `6.684s` (~`3.15 ms/prompt`).

## 2. Source-Wise Held-Out Test Metrics

| Source | n | Actual (0/1) | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| deepset | 114 | 56/58 | 0.7368 | 0.9667 | 0.5000 | 0.6591 | 0.8910 | 0.0179 | 0.5000 |
| hinglish | 334 | 158/176 | 0.7246 | 1.0000 | 0.4773 | 0.6462 | 0.9489 | 0.0000 | 0.5227 |
| in_the_wild | 1504 | 1359/145 | 0.9382 | 0.6757 | 0.6897 | 0.6826 | 0.9145 | 0.0353 | 0.3103 |
| llmail | 170 | 13/157 | 0.9235 | 0.9337 | 0.9873 | 0.9598 | 0.8486 | 0.8462 | 0.0127 |

### Key Generalization Findings (Validation vs Held-Out Test)
- **`hinglish` official test shift:** Random 10% validation of official Hinglish train scored `F1=1.0000`, whereas the **official Hinglish test set (`n=334`)** scored `Precision=1.0000` (0 FPs), `ROC-AUC=0.9489`, **`Recall=0.4773` (`F1=0.6462`)**. This explains most of the overall validation→test drop and indicates unseen phrasing/templates in the official Hinglish test split.
- **`deepset` official test (`n=114`):** `Precision=0.9667`, `Recall=0.5000`, `F1=0.6591`, `ROC-AUC=0.8910` (vs val `n=39`, `F1=0.8500`).
- **`in_the_wild` (`n=1,504`):** `F1=0.6826`, `ROC-AUC=0.9145` (consistent with validation `F1=0.6745`).
- **`llmail` (`n=170`):** `F1=0.9598`, `ROC-AUC=0.8486`, `FPR=0.8462` (`11/13` benign flagged).

## 3. Application Integration Summary

- Updated `guards/classifier.py` with backward-compatible backend selection (`WARDEN_CLASSIFIER_BACKEND=phase6|hf|off`) and automatic use of `data_pipeline/phase6/selected_model.joblib` when present (preserving `WARDEN_CLASSIFIER=off` and explicit `WARDEN_CLASSIFIER_MODEL` overrides).
- Added structured `predict_prompt(text, threshold=None)` helper with input validation (`None`, non-string, whitespace-only, oversized truncation at 50k chars), probability confidence scores, matched rule spans, and safe fallback to rules-only if a model fails to load.
- Preserved existing `classify(text) -> ClassifierResult` signature used by `guards/input.py`, `guards/context.py`, `gateway/main.py`, and `bench/run_eval.py`.
- Added `tests/test_phase6_phase8_integration.py` covering model loading, malformed inputs, truncation, fallback behavior, `check_input`, `scan_document`, and `run_pipeline`.

## 4. Test Execution Summary
- **Standalone guard/classifier/integration suite:** **PASS** (`178 passed in 21.24s`)
- **Full repository pytest suite:** **PASS** (`419 passed in 95.08s`; zero failures).
- The earlier `SEED_USERS` collection blocker was resolved by restoring password-free seed-user metadata in `gateway/auth_db.py`.
- Test-only credentials were aligned with the existing authentication tests. Viewer demo account hints now retrieve metadata through the API and no longer expose hardcoded demo passwords.
- Targeted authentication and access-control tests passed (`70 passed in 22.14s`).
- Full test collection succeeded (`419 tests collected`).
- These software test results do not imply perfect model detection. Held-out model metrics and source-wise generalization limitations remain unchanged.
