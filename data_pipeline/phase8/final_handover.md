# WardenAI ? Final Project Handover (Phases 4?8)

- **Updated (UTC):** 2026-12-30T20:18:18.372028+00:00
- **Branch:** `new-branch`
- **HEAD:** `29e77129730a9991d5125ad3c7119fabcf75d4c2`
- **Full test suite:** **419 passed, 0 failed**

## Phase completion

| Phase | Status | Result |
|---|---|---|
| Phase 4 ? Dataset preparation and quality audit | PASS | 19,869 records; no invalid rows or cross-split duplicate leakage |
| Phase 5 ? Baseline model | PASS | Validation F1 0.8778; ROC-AUC 0.9805 |
| Phase 6 ? Model comparison and selection | PASS | 9 models compared; selected `sgd_modified_huber_balanced`; validation F1 0.8827 |
| Phase 7 ? Offline benchmark evaluation | PASS | 11 benchmark suites executed |
| Phase 8 ? Integration and final testing | PASS | Integration passed; full pytest suite 419 passed |

## Phase 4 dataset

- Train: 15,786 records
- Validation: 1,961 records
- Test: 2,122 records
- Total: 19,869 records
- Invalid rows: 0
- Unique text records: 19,869
- No cross-split duplicate leakage detected.

The Phase 4 dataset and its split files remain unchanged.

## Phase 6 model selection

Selected model: `sgd_modified_huber_balanced`

- Validation accuracy: 0.9465
- Validation precision: 0.8916
- Validation recall: 0.8739
- Validation F1: 0.8827
- Validation ROC-AUC: 0.9714
- Macro-source F1: 0.8708

Nine models were compared. LinearSVC had a higher validation F1 but was not selected because the chosen integration required probability estimates.

## Phase 7 benchmark findings

Eleven offline benchmark suites were executed.

Important limitations:
- WardenAI prompt benchmark F1: 0.6582.
- LLMail benign email false-positive rate: 0.3645.
- BIPIA indirect-context recall: 0.0160.
- AgentDojo static-goal recall: 0.0.
- Out-of-task toxicity and red-teaming datasets remain separate from the main binary prompt-injection evaluation.

These benchmark results should not be combined into a single score because their tasks and label definitions differ.

## Phase 8 integration and held-out evaluation

Integrated model: `sgd_modified_huber_balanced`

The classifier supports backend selection through `WARDEN_CLASSIFIER_BACKEND=phase6|hf|off`, preserves the existing `classify()` interface, and provides `predict_prompt()` with input validation and safe rules-only fallback.

Held-out test results (n=2,122; evaluated once):

| Metric | Result |
|---|---:|
| Accuracy | 0.8926 |
| Balanced accuracy | 0.8244 |
| Precision | 0.8598 |
| Recall | 0.6866 |
| F1 | 0.7635 |
| ROC-AUC | 0.9427 |
| False-positive rate | 0.0378 |
| False-negative rate | 0.3134 |

Confusion matrix: `[[1526, 60], [168, 368]]`.

The held-out results are not changed by the software test fixes.

### Generalization limitations

- Hinglish held-out recall: 0.4773.
- Deepset held-out recall: 0.5000.
- LLMail held-out false-positive rate: 0.8462 (11 of 13 benign examples).
- Several out-of-task attack benchmarks show very low recall.

The model is not production-ready as a standalone security boundary. Keep it layered behind deterministic rules, context checks, RAG Guard, RBAC, provenance tracking, and output validation. Further representative data, threshold calibration, and GPU-based transformer evaluation are recommended before deployment.

## Authentication and viewer fixes

- Restored password-free `SEED_USERS` metadata in `gateway/auth_db.py`, resolving the import blocker.
- Updated test-only credential configuration to match the authentication tests.
- Removed hardcoded demo passwords from viewer pages.
- Demo account hints use the API and fill the email only, not a password.
- Backups of the original viewer files were retained.

Test credentials are for automated testing only and must not be used as production credentials.

## Final software verification

- Full pytest suite: **419 passed in 95.08s**.
- Targeted authentication/access-control tests: **70 passed in 22.14s**.
- Full test collection: **419 tests collected**.
- `git diff --check`: clean at the previous verification.
- Merge-conflict marker scan: no matches at the previous verification.

## Repository state

- Branch: `new-branch`
- HEAD: `29e77129730a9991d5125ad3c7119fabcf75d4c2`
- This handover update does not create a commit or push changes.
- Phase 4 dataset and held-out evaluation metrics are preserved.

## Recommended next work

1. Improve Hinglish and Deepset generalization.
2. Investigate LLMail benign false positives.
3. Expand representative indirect prompt-injection and tool-misuse evaluation.
4. Evaluate a transformer model using a GPU environment such as Kaggle.
5. Continue security testing of the complete layered application.
