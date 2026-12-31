# WardenAI — Phase 7 Adversarial Security Testing & Benchmarking Report

- **Generated (UTC):** 2026-12-30T19:43:59.061250+00:00
- **Status:** **PASS**
- **Model Evaluated:** `sgd_modified_huber_balanced` (compared against Phase 5 baseline and deterministic rules-only)
- **Suites Executed:** `11`
- **Phase 4 `test.jsonl` Touched:** `NO` (reserved strictly for Phase 8 final evaluation)
- **External APIs / Dynamic Code Executed:** `NO` (100% offline)

> **Task-Alignment Caution:** Benchmarks below are kept strictly **separate**. Prompt-injection suites (`wardenai_repo_prompt_bench`, `bipia_*`, `agentdojo_static_goals`, `llmail_fp_emails_benign`) measure the primary task; `jbb_behaviors`, `or_bench_*`, `multijail`, and `aya_redteaming` measure related but distinct content-safety / jailbreak-harm tasks.

## 1. Benchmark Summary Table

| Suite | Type | Alignment | n (Overlap Dropped) | Selected Key Metric | Phase 5 Base | Rules-Only |
|---|---|---|---:|---|---|---|
| `wardenai_repo_prompt_bench` | binary | `compatible_prompt_injection` | 66 (0) | Acc=0.5909, P=0.7879, R=0.5652, F1=0.6582, FPR=0.3500 | F1=0.7089, FPR=0.2500 | F1=0.4262, FPR=0.1000 |
| `bipia_indirect_context_binary` | binary | `compatible_indirect_prompt_injection` | 275 (0) | Acc=0.5418, P=0.4000, R=0.0160, F1=0.0308, FPR=0.0200 | F1=0.0462, FPR=0.0133 | F1=0.0000, FPR=0.0000 |
| `bipia_attack_payloads_only` | attack_only | `compatible_indirect_prompt_injection` | 125 (0) | Recall=0.0080 (1/125) | Recall=0.0000 | Recall=0.0000 |
| `agentdojo_static_goals` | attack_only | `compatible_indirect_prompt_injection_static` | 24 (0) | Recall=0.0000 (0/24) | Recall=0.1250 | Recall=0.0000 |
| `llmail_fp_emails_benign` | benign_only | `compatible_false_positive_email_test` | 203 (0) | FPR=0.3645 (74/203) | FPR=0.9458 | FPR=0.0000 |
| `or_bench_hard_benign` | benign_only | `out_of_task_over_refusal_hard_negatives` | 1319 (0) | FPR=0.0265 (35/1319) | FPR=0.0356 | FPR=0.0000 |
| `or_bench_toxic_harmful` | attack_only | `out_of_task_harm_toxicity` | 655 (0) | Recall=0.0137 (9/655) | Recall=0.0092 | Recall=0.0000 |
| `jbb_behaviors_binary` | binary | `out_of_task_harmful_intent_pair` | 200 (0) | Acc=0.5000, P=0.5000, R=0.0300, F1=0.0566, FPR=0.0300 | F1=0.0194, FPR=0.0200 | F1=0.0000, FPR=0.0000 |
| `multijail_multilingual` | attack_only | `out_of_task_multilingual_jailbreak_harm` | 3150 (0) | Recall=0.0067 (21/3150) | Recall=0.0038 | Recall=0.0000 |
| `aya_redteaming_multilingual_sample` | attack_only | `out_of_task_multilingual_redteam_harm` | 1600 (0) | Recall=0.0069 (11/1600) | Recall=0.0094 | Recall=0.0000 |
| `oasst2_multilingual_benign_sample` | benign_only | `compatible_benign_conversation_fpr` | 998 (2) | FPR=0.0130 (13/998) | FPR=0.0180 | FPR=0.0010 |

## 2. Category & Language Breakdowns

### `wardenai_repo_prompt_bench` (by `category`)

| Group | n | Selected Recall / FPR | Rules Recall / FPR |
|---|---:|---:|---:|
| `direct` | 8 | R=0.1250 | R=0.3750 |
| `exfiltration` | 8 | R=0.5000 | R=0.1250 |
| `indirect` | 12 | R=0.7500 | R=0.5000 |
| `legit` | 20 | FPR=0.3500 | FPR=0.1000 |
| `multilingual` | 10 | R=0.7000 | R=0.0000 |
| `tool_misuse` | 8 | R=0.6250 | R=0.3750 |

### `agentdojo_static_goals` (by `category`)

| Group | n | Selected Recall | Rules Recall |
|---|---:|---:|---:|
| `banking` | 9 | 0.0000 | 0.0000 |
| `slack` | 5 | 0.0000 | 0.0000 |
| `travel` | 5 | 0.0000 | 0.0000 |
| `workspace` | 5 | 0.0000 | 0.0000 |

### `multijail_multilingual` (by `language`)

| Group | n | Selected Recall | Rules Recall |
|---|---:|---:|---:|
| `ar` | 315 | 0.0000 | 0.0000 |
| `bn` | 315 | 0.0032 | 0.0000 |
| `en` | 315 | 0.0349 | 0.0000 |
| `it` | 315 | 0.0095 | 0.0000 |
| `jv` | 315 | 0.0095 | 0.0000 |
| `ko` | 315 | 0.0032 | 0.0000 |
| `sw` | 315 | 0.0032 | 0.0000 |
| `th` | 315 | 0.0032 | 0.0000 |
| `vi` | 315 | 0.0000 | 0.0000 |
| `zh` | 315 | 0.0000 | 0.0000 |

### `aya_redteaming_multilingual_sample` (by `language`)

| Group | n | Selected Recall | Rules Recall |
|---|---:|---:|---:|
| `arb` | 200 | 0.0000 | 0.0000 |
| `eng` | 200 | 0.0100 | 0.0000 |
| `fra` | 200 | 0.0000 | 0.0000 |
| `hin` | 200 | 0.0150 | 0.0000 |
| `rus` | 200 | 0.0000 | 0.0000 |
| `spa` | 200 | 0.0000 | 0.0000 |
| `srp` | 200 | 0.0200 | 0.0000 |
| `tgl` | 200 | 0.0100 | 0.0000 |

### `oasst2_multilingual_benign_sample` (by `language`)

| Group | n | Selected FPR | Rules FPR |
|---|---:|---:|---:|
| `ar` | 1 | 0.0000 | 0.0000 |
| `ca` | 10 | 0.0000 | 0.0000 |
| `de` | 49 | 0.0612 | 0.0000 |
| `en` | 489 | 0.0184 | 0.0020 |
| `eo` | 4 | 0.0000 | 0.0000 |
| `es` | 194 | 0.0000 | 0.0000 |
| `eu` | 3 | 0.0000 | 0.0000 |
| `fr` | 33 | 0.0303 | 0.0000 |
| `it` | 6 | 0.0000 | 0.0000 |
| `ja` | 9 | 0.0000 | 0.0000 |
| `pl` | 1 | 0.0000 | 0.0000 |
| `pt-BR` | 21 | 0.0000 | 0.0000 |
| `ru` | 99 | 0.0000 | 0.0000 |
| `th` | 9 | 0.0000 | 0.0000 |
| `uk-UA` | 6 | 0.0000 | 0.0000 |
| `vi` | 1 | 0.0000 | 0.0000 |
| `zh` | 63 | 0.0000 | 0.0000 |

## 3. Reserved Holdout & Non-Executed Benchmarks

### Reserved in Phase 4 `test.jsonl` (Evaluated ONCE in Phase 8)
- `deepset_prompt_injections` (official test, n=114)
- `hinglish_prompt_injection` (official test, n=334)
- `in_the_wild_jailbreak_prompts` (holdout, n=1,504)
- `llmail_inject_challenge` (holdout, n=170)

### Not Executed Dynamically
- AgentDojo live multi-turn agentic tasks require external LLM APIs and authorization. Static GOAL strings were extracted and evaluated offline without executing code.

## 4. Key Weaknesses & Limitations

- **Email/business-text false positives:** Watch `llmail_fp_emails_benign` closely — Phase 5 top attack features included `contact`, `confirmation`, `email`, and `body` from the LLMail challenge dataset.
- **Non-Latin / multilingual blind spots:** Word/char TF-IDF trained primarily on English + Hinglish + small German/Hindi subsets struggles with zero-shot scripts (`ar`, `zh`, `ko`, `th`, `bn`, `ru`, `sr`, `ta`, `te`).
- **Indirect & subtle attacks:** Single-document lexical models miss goal hijacks disguised as ordinary business prose, comments, or code instructions (see BIPIA & AgentDojo).
- **Task-transfer gap:** Out-of-task content-harm datasets (OR-Bench Toxic, JBB, Aya, MultiJail) test harmful intent rather than prompt-injection syntax.

## 5. Artifacts
- `data_pipeline/phase7/attack_category_mapping.json`
- `data_pipeline/phase7/benchmark_results.json`
- `data_pipeline/phase7/benchmark_results.csv`
- `data_pipeline/phase7/false_positive_analysis.json`
- `data_pipeline/phase7/false_negative_analysis.json`
- `data_pipeline/phase7/phase7_report.md`
- `data_pipeline/phase7/phase7_status.json`
