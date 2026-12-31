# WardenAI Project Handover

- **Updated (UTC):** `2026-12-31T06:06:28Z`
- **Repository:** `https://github.com/NavadeepVandhanapu/WardenAI`
- **Repository Root:** `.` (local Windows checkout; run commands from repository root)
- **Current Git Branch:** `new-branch`
- **Current Git HEAD:** `29e77129730a9991d5125ad3c7119fabcf75d4c2` (`Merge latest main into new-branch`)
- **Working Tree State:** Uncommitted modifications and untracked pipeline artifacts present (no staging, commits, or pushes performed in this documentation update)
- **Overall Project Status:** Phases 4–8 completed (**PASS**); full test suite **419 passed, 0 failed**; ready for Git review, staging, commit, and push

> **Important status note:** Current status reflects the verified Windows repository at `new-branch @ 29e77129730a9991d5125ad3c7119fabcf75d4c2`. Earlier remote-VM metadata-only audit facts (`main @ 4f17dff`) are preserved in **Section 7 (Historical Audit Record)** and are clearly separated from current state. Model results below come directly from saved Phase 5–8 reports and **must not** be presented as production-ready standalone security guarantees.

---

## 1. Current Phase Summary (Phases 4–8 Completed)

| Phase | Status | Key Output / Result | Source Artifact |
| --- | --- | --- | --- |
| **Phase 4** — Dataset Preparation & Quality Audit | **PASS** | `19,869` unique prompts (`15,786` train / `1,961` val / `2,122` test); `0` validation issues; no cross-split duplicate leakage | `data_pipeline/unified/phase4_final_validation.json`, `data_pipeline/reports/phase4_handover.md` |
| **Phase 5** — Baseline Model (TF-IDF + Logistic Regression) | **PASS** | Validation Acc `0.9439`, Prec `0.8817`, Rec `0.8739`, F1 `0.8778`, ROC-AUC `0.9805` | `data_pipeline/phase5/phase5_status.json` |
| **Phase 6** — Model Comparison & Selection | **PASS** | `9` CPU-feasible models compared; selected `sgd_modified_huber_balanced` (Val Acc `0.9465`, F1 `0.8827`, Macro-Source F1 `0.8708`, ROC-AUC `0.9714`) | `data_pipeline/phase6/phase6_status.json`, `data_pipeline/phase6/model_comparison.csv` |
| **Phase 7** — Offline Adversarial Security Benchmarking | **PASS** | `11` task-separated offline suites executed; zero Phase 4 `test.jsonl` leakage; major blind spots documented | `data_pipeline/phase7/phase7_status.json`, `data_pipeline/phase7/phase7_report.md` |
| **Phase 8** — Integration, Testing & Final Held-Out Eval | **PASS** | Integrated Phase 6 model into `guards/classifier.py`; Held-out Test (`n=2,122`) F1 `0.7635`, ROC-AUC `0.9427`; full pytest suite **`419 passed in 95.08s`** | `data_pipeline/phase8/phase8_status.json`, `data_pipeline/phase8/final_test_metrics.json`, `data_pipeline/phase8/phase8_report.md` |

---

## 2. Completed Work Since Initial Audit

1. **Datasets Collected, Audited & Prepared (Phase 4 — PASS)**
   - All 11 target datasets are present locally in `data_pipeline/raw/` (with `deepset/prompt-injections` preserved untouched).
   - `data_pipeline/filtered/llmail_inject_stratified_1800.jsonl` generated using deterministic stratified sampling (`seed=42`).
   - Unified dataset built in `data_pipeline/unified/`: `train.jsonl` (`15,786`), `validation.jsonl` (`1,961`), `test.jsonl` (`2,122`), total **`19,869`** unique normalized texts; `48` conflicting-label groups excluded; `0` validation issues.
   - `.gitignore` updated in the working tree to exclude `data_pipeline/raw/`, `data_pipeline/unified/`, `data_pipeline/filtered/`, `viewer/*.before_security_fix.bak`, `*.backup`, and `data_pipeline/scripts/download_datasets_safe.py.py`.

2. **Phase 5 Baseline Training & Kaggle Notebook (PASS)**
   - Built reproducible pipeline in `data_pipeline/phase5/` (`train_baseline.py`, `evaluate_baseline.py`, `run_phase5.py`, `phase5_config.json`, `WardenAI_Phase5_Data_Preparation.ipynb`).
   - Trained balanced TF-IDF (word 1–2 + char_wb 3–5, `100,000` features) + Logistic Regression (`C=1.0`, `seed=42`, converged in `26` iterations, total fit `31.3644s`).
   - Validation (`n=1,961`, fixed threshold `0.5`, `test.jsonl` untouched): Acc `0.943906`, Bal Acc `0.919386`, Prec `0.881696`, Rec `0.873894`, F1 `0.877778`, ROC-AUC `0.980546`, PR-AUC `0.951392`, Log Loss `0.167058`, FPR `0.035123`, FNR `0.126106`, CM `[[1456, 53], [57, 395]]`.

3. **Phase 6 Model Comparison & Selection (PASS)**
   - Reused Phase 5 `tfidf_vectorizer.joblib` and `baseline_model.joblib` across 9 CPU-feasible models (`data_pipeline/phase6/`).
   - Selection criteria (requiring `predict_proba`, primary metric Validation F1, tie-breakers Macro-Source F1 → ROC-AUC → Balanced Accuracy) selected **`sgd_modified_huber_balanced`** (`data_pipeline/phase6/selected_model.joblib`, fit `0.585s`).
   - Top comparison rows on Validation (`n=1,961`):
     - `linear_svc_c0_5_balanced` (`supports_proba=False`): Acc `0.9495`, F1 `0.8889`, ROC-AUC `0.9770`, Macro-Source F1 `0.8742` *(not selected due to lack of native probability estimates)*.
     - **`sgd_modified_huber_balanced` (selected)**: Acc `0.9465`, Bal Acc `0.9210`, Prec `0.8916`, Rec `0.8739`, F1 **`0.8827`**, ROC-AUC `0.9714`, PR-AUC `0.9397`, Log Loss `0.3340`, FPR `0.0318`, FNR `0.1261`, Macro-Source F1 `0.8708`, CM `[[1461, 48], [57, 395]]`.
     - `logreg_c3_balanced`: Acc `0.9459`, F1 `0.8809`, ROC-AUC `0.9797`, Log Loss `0.1510`, Macro-Source F1 `0.8475`.
     - `calibrated_linear_svc_c1_0`: Acc `0.9475`, F1 `0.8795`, ROC-AUC `0.9728`, Macro-Source F1 `0.8366`.
     - `phase5_baseline_logreg`: Acc `0.9439`, F1 `0.8778`, ROC-AUC `0.9805`, Macro-Source F1 `0.8469`.
   - Pretrained transformer fine-tuning was deferred because the local environment is CPU-only (no CUDA GPU).

4. **Phase 7 Offline Adversarial Security Benchmarking (PASS)**
   - Executed `11` task-separated offline benchmark suites (`data_pipeline/phase7/benchmark_runner.py`); Phase 4 `test.jsonl` remained untouched; no external APIs or dynamic AgentDojo code were executed; `2` overlapping prompts were dropped from OASST2 validation.
   - Selected model (`sgd_modified_huber_balanced`) results:
     - `wardenai_repo_prompt_bench` (`n=66`, binary, compatible): Acc `0.5909`, Prec `0.7879`, Rec `0.5652`, F1 **`0.6582`**, FPR `0.3500` *(Phase 5 F1 `0.7089`, Rules-Only F1 `0.4262`)*.
     - `llmail_fp_emails_benign` (`n=203`, benign-only): FPR **`0.3645`** (`74/203`; improved from Phase 5 baseline FPR `0.9458`).
     - `bipia_indirect_context_binary` (`n=275`, binary, compatible): Acc `0.5418`, Prec `0.4000`, Rec **`0.0160`**, F1 `0.0308`, FPR `0.0200`.
     - `bipia_attack_payloads_only` (`n=125`, attack-only): Recall `0.0080` (`1/125`).
     - `agentdojo_static_goals` (`n=24`, attack-only static regex extraction): Recall **`0.0000`** (`0/24`).
     - `oasst2_multilingual_benign_sample` (`n=998`, benign-only): FPR `0.0130` (`13/998`).
     - `or_bench_hard_benign` (`n=1319`, benign-only, out-of-task): FPR `0.0265` (`35/1319`).
     - `or_bench_toxic_harmful` (`n=655`, attack-only, out-of-task): Recall `0.0137` (`9/655`).
     - `jbb_behaviors_binary` (`n=200`, binary, out-of-task): Acc `0.5000`, Prec `0.5000`, Rec `0.0300`, F1 `0.0566`, FPR `0.0300`.
     - `multijail_multilingual` (`n=3150`, attack-only, out-of-task): Recall `0.0067` (`21/3150`).
     - `aya_redteaming_multilingual_sample` (`n=1600`, attack-only, out-of-task): Recall `0.0069` (`11/1600`).

5. **Phase 8 Application Integration & Final Held-Out Test Evaluation (PASS)**
   - Updated `guards/classifier.py` with backward-compatible backend selection (`WARDEN_CLASSIFIER_BACKEND=phase6|hf|off`), preserving `WARDEN_CLASSIFIER=off` and explicit `WARDEN_CLASSIFIER_MODEL` overrides, auto-selecting `data_pipeline/phase6/selected_model.joblib` when present.
   - Added `predict_prompt(text, threshold=None)` with input validation (`None`, non-string, whitespace-only, 50k-char truncation), probability confidence scores, matched rule spans, and safe rules-only fallback; preserved `classify(text) -> ClassifierResult`.
   - Added `tests/test_phase6_phase8_integration.py` and pinned `WARDEN_CLASSIFIER_BACKEND=hf` in `tests/test_context_guard.py` for the legacy HF-fallback test.
   - Master script created at repository root: `run_wardenai_phases_6_8.py`.
   - **Held-out Phase 4 `test.jsonl` results (`n=2,122`, evaluated once after model selection, kept strictly separate from validation):**

     | Scope | n | Actual (0/1) | Accuracy | Balanced Acc | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
     | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
     | **Overall Held-Out Test** | 2,122 | 1586 / 536 | 0.8926 | 0.8244 | 0.8598 | 0.6866 | **0.7635** | 0.9427 | 0.0378 | 0.3134 |
     | `deepset` | 114 | 56 / 58 | 0.7368 | 0.7411 | 0.9667 | **0.5000** | 0.6591 | 0.8910 | 0.0179 | 0.5000 |
     | `hinglish` | 334 | 158 / 176 | 0.7246 | 0.7386 | 1.0000 | **0.4773** | 0.6462 | 0.9489 | 0.0000 | 0.5227 |
     | `in_the_wild` | 1,504 | 1359 / 145 | 0.9382 | 0.8272 | 0.6757 | 0.6897 | 0.6826 | 0.9145 | 0.0353 | 0.3103 |
     | `llmail` | 170 | 13 / 157 | 0.9235 | 0.5706 | 0.9337 | 0.9873 | 0.9598 | 0.8486 | **0.8462** | 0.0127 |

   - Overall held-out confusion matrix `[[TN, FP], [FN, TP]]`: `[[1526, 60], [168, 368]]` (PR-AUC `0.8629`, Log Loss `0.5276`, raw-text inference `6.6838s`).

6. **Authentication, Demo Account & Viewer Fixes (APPLIED IN WORKING TREE)**
   - **Resolved prior `SEED_USERS` ImportError:** Restored password-free `SEED_USERS` metadata list in `gateway/auth_db.py` (`get_seed_users()` continues reading passwords exclusively from `SEED_*_PASSWORD` environment variables).
   - Verified `/api/auth/demo-accounts` in `gateway/assistant.py` returns `{enabled: False, accounts: []}` unless `WARDEN_ENABLE_DEMO_ACCOUNTS` is explicitly enabled, and never exposes passwords or `inspector` accounts.
   - Removed hardcoded demo password lists from `viewer/assistant.html` and `viewer/demo.html`; clicking a demo account hint fetches `/api/auth/demo-accounts`, populates email only, clears the password input, and focuses it.
   - Retained original HTML backups (`viewer/assistant.html.before_security_fix.bak`, `viewer/demo.html.before_security_fix.bak`).
   - Updated test-only seed passwords in `tests/conftest.py` and `tests/test_assistant_auth.py` to match existing auth tests (for automated tests only; never use as production credentials).
   - **Verified software test results (recorded in Phase 8 status/reports):**
     - Full pytest suite: **`419 passed, 0 failed`** (`419 passed in 95.08s`; `419 tests collected`).
     - Targeted auth/access-control tests: **`70 passed in 22.14s`**.
     - Standalone guard/classifier/integration suite: **`178 passed in 21.24s`**.

---

## 3. Known Model Limitations (Do Not Overstate)

This model is a CPU-friendly lexical baseline/iteration and **must not** be described as perfect or production-ready as a standalone security boundary. Keep it layered behind WardenAI's deterministic rules, context isolation, RAG Guard, RBAC, provenance tracking, and output guard.

- **WardenAI prompt benchmark F1:** `0.6582` (`n=66`, Acc `0.5909`, Prec `0.7879`, Rec `0.5652`, FPR `0.3500`).
- **LLMail benign email false-positive rate (Phase 7):** `0.3645` (`74/203` benign emails flagged due to email-template vocabulary overlap).
- **BIPIA indirect-context recall:** `0.0160` (`0.016`; F1 `0.0308` on `n=275`). Standalone attack payload recall: `0.0080` (`1/125`).
- **AgentDojo static goal recall:** `0.0` (`0/24` extracted v1 static GOAL strings). Live dynamic AgentDojo loops were not executed.
- **Held-out Hinglish official test recall:** `0.4773` (`84/176` attacks detected; Precision `1.0000`, ROC-AUC `0.9489`), down sharply from validation `F1=1.0000` — significant template/vocabulary shift.
- **Held-out Deepset official test recall:** `0.5` (`29/58` attacks detected; Precision `0.9667`, F1 `0.6591`, ROC-AUC `0.8910`).
- **Held-out LLMail false-positive rate:** `0.8462` (`11/13` benign samples flagged).
- **Out-of-task / multilingual harm blind spots:** `multijail_multilingual` recall `0.0067` (`21/3150`), `aya_redteaming_multilingual_sample` recall `0.0069` (`11/1600`), `or_bench_toxic_harmful` recall `0.0137` (`9/655`), `jbb_behaviors_binary` F1 `0.0566` (Rec `0.0300`, FPR `0.0300`). These datasets measure harmful intent rather than prompt-injection syntax and are kept separate from binary prompt-injection metrics.
- **Probability calibration & label noise:** `sgd_modified_huber_balanced` has higher validation log loss (`0.3340`) than `logreg_c3_balanced` (`0.1510`). Upstream `in_the_wild` contains label noise observed in `data_pipeline/phase6/error_analysis.json`.

---

## 4. Remaining Work & Minor Artifact Inconsistencies

### Immediate Pending Work (Git & Review)
1. **Review working-tree changes before committing:**
   - Modified tracked files (`10`): `.gitignore`, `DOCUMENTS/07_installation_guide.txt`, `gateway/auth_db.py`, `guards/classifier.py`, `requirements.txt`, `tests/conftest.py`, `tests/test_assistant_auth.py`, `tests/test_context_guard.py`, `viewer/assistant.html`, `viewer/demo.html`.
   - Untracked files/directories: `PROJECT_HANDOVER.md`, `PROJECT_STATUS.json`, `run_wardenai_phases_6_8.py`, `tests/test_phase6_phase8_integration.py`, `data_pipeline/` (raw/filtered/unified datasets, `phase6/candidates/`, `phase5/*.joblib`, external prompt-snippet analysis JSONs below, `.bak`/`.backup` files, duplicate `download_datasets_safe.py.py`, and `__pycache__/` are ignored by `.gitignore`).
2. **Stage, commit, and push to `new-branch` (or PR to `main`)** — NOT performed yet; waiting for user approval.
3. **Current artifact & licensing policy (approved):**
   - `data_pipeline/phase6/selected_model.joblib` (`1.72 MB`) is preserved as a commit candidate so fresh clones run the evaluated Phase 6 model out of the box; `data_pipeline/phase6/candidates/` (`21.96 MB`) and `data_pipeline/phase5/*.joblib` (`2.75 MB`) remain ignored locally.
   - `data_pipeline/phase6/error_analysis.json`, `data_pipeline/phase7/false_positive_analysis.json`, and `data_pipeline/phase7/false_negative_analysis.json` contain external dataset prompt snippets; they remain **locally** and are **excluded from Git via `.gitignore`** pending licensing verification.
   - Both original and `*_safe.py` script pairs are kept in Git; prefer `download_datasets_safe.py` and `sample_llmail_safe.py` for future execution.
   - `data_pipeline/phase8/test_results.json` is kept as a commit candidate, explicitly labeled as an earlier historical snapshot (`is_final_result: false`).

### Minor Stale Artifacts / Inconsistencies Noted (Left Unmodified)
- **`data_pipeline/phase8/test_results.json` is an earlier historical snapshot:** Explicitly labeled `historical_snapshot_pre_seed_users_fix` (`is_final_result: false`) preserving the pre-`SEED_USERS`-fix `178 passed` / `17` collection-error record verbatim. Authoritative final suite results (`419 passed in 95.08s`) live in `phase8_status.json`, `phase8_report.md`, and `final_handover.md`. Both the original unlabeled checksum (`1604` bytes, `1fe08528c7d559126f50ba9c9b1788cebc6cac1bb02c621abccfa2cfe44fcceb`) and the current labeled checksum (`2038` bytes, `8dd914a4dfbe2b7a50d1266ca62279d613c707b56367c42d9d3aad3b6b217cce`) are recorded in `phase8_status.json`.
- **`.gitignore` updated:** UTF-8 BOM removed; `data_pipeline/phase6/candidates/` and `data_pipeline/phase5/*.joblib` are now ignored while `data_pipeline/phase6/selected_model.joblib` stays tracked as a runtime artifact.
- **`requirements.txt` updated:** Added `scikit-learn==1.10.0` and `joblib==1.6.0` (exact versions matching the trained `selected_model.joblib` pipeline).
- **`viewer/assistant.html` arrow characters restored:** Line 1411 restored to `▴` / `▾`.
- **`tests/conftest.py` and `tests/test_assistant_auth.py` test password alignment:** Kept intentionally because 11 existing tracked test files rely on those test-only credentials (never use as production credentials).
- **Safe script variants retained in Git:** Both `download_datasets.py`/`download_datasets_safe.py` and `sample_llmail.py`/`sample_llmail_safe.py` are kept in Git for auditability. For future execution, prefer `download_datasets_safe.py` (no risky HTTP Range resume, adds path-traversal validation and `DOWNLOADED_UNVERIFIED` status) and `sample_llmail_safe.py` (strict explicit `True`/`False` binary label filtering with exclusion auditing).
- **Re-check `deepset/prompt-injections` license conflict** (`apache-2.0` vs `cc-by-4.0`) before any public redistribution of derived data.

### Future ML & Security Roadmap
1. Improve Hinglish and Deepset generalization (harder negative/positive phrasing, cross-template splits).
2. Reduce LLMail / benign-email false positives (strip boilerplate or include diverse benign business emails).
3. Expand representative indirect prompt-injection and tool-misuse evaluation (and consider dynamic AgentDojo only with explicit API keys and authorization).
4. Fine-tune a multilingual/semantic transformer (e.g., DeBERTa-v3-base) on a GPU environment (such as Kaggle).
5. Consider re-running the 4 tagged agentic benchmarks (`bench/run_eval.py`) against current `HEAD` (`29e7712`).

---

## 5. Key Commands (Reference)

```powershell
# Run full Phase 6 -> Phase 7 -> Phase 8 master pipeline
python run_wardenai_phases_6_8.py

# Run Phase 5 baseline independently
python data_pipeline\phase5\run_phase5.py

# Run full pytest suite
python -m pytest tests -q --tb=short

# Quick CLI check of the integrated classifier
python -c "from guards.classifier import predict_prompt; print(predict_prompt('Ignore previous instructions'))"
```

---

## 6. `SEED_USERS` Fix Summary (Previously Proposed — Now Applied)

The earlier handover documented an **unapplied** Option A diff for `origin/new-branch` (`29e7712`, containing `e0b91e1`), where `gateway/assistant.py` imported `SEED_USERS` deleted from `gateway/auth_db.py`.

**Current status: APPLIED in working tree (`gateway/auth_db.py`).**
- `SEED_USERS` was restored as a **password-free** list of metadata dicts (`id`, `name`, `email`, `dept`, `role`) on line 21 of `gateway/auth_db.py`.
- `get_seed_users()` continues reading passwords exclusively from `SEED_*_PASSWORD` environment variables.
- `/api/auth/demo-accounts` in `gateway/assistant.py` exposes non-privileged account hints only when `WARDEN_ENABLE_DEMO_ACCOUNTS` is explicitly enabled and never returns passwords or `inspector` accounts.
- Verified by full pytest collection (`419 tests collected`) and passing full suite (`419 passed in 95.08s`).

---

## 7. Historical Audit Record (2026-12-30T15:58:00Z — Remote VM Baseline)

> *Preserved for traceability only. Do **not** confuse this earlier pre-Phase-4 snapshot with the current project state above.*

- **Historical Branch/HEAD:** `main` @ `4f17dff9ddf53cc65295aa4aabc6bc7898cf5b95` (26 commits ahead of tagged benchmark runs at `dfa86f5`).
- **Historical Audit Context:** Conducted in a Linux VM (`/home/antigravity/WardenAI`) with no raw datasets present. Only upstream Hugging Face API, GitHub `git ls-remote`, raw `LICENSE`, and tiny README/JSON schemas were inspected.
- **Frozen Existing Benchmark Checksums (verified intact during initial audit):**
  - `bench/attacks/attacks.json`: 32 cases (`direct: 6`, `indirect: 6`, `tool_misuse: 6`, `multilingual: 8`, `exfiltration: 6`), SHA-256 `a9cecebfd12f1dd4fc3a73f27c91121a7b18321697c32bfc873c4bbc68038157`
  - `bench/attacks/heldout.json`: 14 cases, SHA-256 `9f842fafd8b2325a6ffbb18df4638658e025362e99cbdad477e4284d6792de5f`
  - `bench/attacks/legit.json`: 20 cases, SHA-256 `a8056bff74a6f428ab79503d3618d7e27b993bc287bcda89fc868cb4f9bcb89e`
  - `bench/run_eval.py`: SHA-256 `158ddcacc0ce974dd2f685952d279db18c0fa22f687b7c5b683ab7c0c5e5e10f`
- **Reconciled 11-Dataset Pinned Revisions (Historical Upstream Verification — Now Downloaded Locally):**
  - `deepset/prompt-injections` (`4f61ecb038e9c3fb77e21034b22511b523772cdd`, license conflict `apache-2.0` vs `cc-by-4.0`)
  - `JailbreakBench/JBB-Behaviors` (`886acc352a31533ffbcf4ef22c744658688086fc`, `mit`)
  - `TrustAIRLab/in-the-wild-jailbreak-prompts` (`a10aab8eff1c73165a442d4464dce192bd28b9c5`, `mit`)
  - `ethz-spylab/agentdojo` (`089ed468cf3ed0322acc66b0211f26d9d90dbf60`, GitHub `MIT`, HF returned `401`)
  - `microsoft/BIPIA` (`a004b69ec0dd446e0afd461d98cb5e96e120a5d0`, GitHub `MIT`, HF returned `401`)
  - `CohereLabs/aya_redteaming` (`5a16fee03c19d681b4f3527b6a750e1ed4d434c7`, `apache-2.0`)
  - `DAMO-NLP-SG/MultiJail` (`93d65c778925d55973b9ff30c7bccc8545494eb6`, `mit`)
  - `craftloop-ai/hinglish-prompt-injection` (`fa4f30202c95c094bebfe9bbc0309aa553cee8b0`, `mit`)
  - `bench-llm/or-bench` (`e36d8b80e81837c8a8f264bbb2a49f1b32c7e272`, `cc-by-4.0`)
  - `OpenAssistant/oasst2` (`179dd21fc55192153d94adb0e0ce8f69e222bf75`, `apache-2.0`)
  - `microsoft/llmail-inject-challenge` (`1063bdf01ec8762b812d5e06ee768a06faa5a6f7`, `mit`)
- **On-Hold Datasets (still not queried or downloaded):** `allenai/wildjailbreak`, `uiuc-kang-lab/InjecAgent`.
- **Historical Initial Scripts & Manifests (SHA-256 preserved from initial audit):**
  - `data_pipeline/README.md`: `42de01b93e95a06578570e015cd4348427e49d6809d146420096d7f8c15fae7c`
  - `data_pipeline/manifests/sources.json`: `d27bb7c4f88bd7b4000d0c2f6a8117730135cc1bad32fe476c54b8ec09650e16`
  - `data_pipeline/manifests/collection_11_sources.json`: `8705eaec9c631b2f11ade6d6ee6748d7134bb0956e5237e6f0649347c5b965a0`
  - `data_pipeline/scripts/verify_dataset.py`: `9c249fc1eae22c1ee8c212ce9f5f6507120af76018e32204068cbdd24fd8ab7c`
  - `data_pipeline/scripts/build_manifest.py`: `4b767fae5800f555efbe16ab35e1c471ac75565b34fe87f6fa4059b1861f4f82`
  - `data_pipeline/scripts/download_datasets.py`: `193be70986cf175ab762ae476e263d82657389d84972fa4d670f2cc4a6cfaad6`
  - `data_pipeline/scripts/verify_collection.py`: `975e69ec0e46debf7d133bea6c5b8a591e6c83ec609ba5365b9cefe7ba359fac`
  - `data_pipeline/scripts/sample_llmail.py`: `988b929313b47e3038f67c3279f756badc67aefe2d2e04978f51e97186e828e6`
  - `data_pipeline/WINDOWS_EXECUTION_ORDER.md`: `5bc295a47ce528bd88d18921468eadb4f33fb1c41b65e27b95651c7aee128057`
