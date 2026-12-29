# WardenAI Verified Facts Sheet

Generated: 2026-12-29 09:38:22 UTC
Source script: docs/tools/make_facts.py

This file is the single source of truth for numbers used in AICUXORA 2027 portal deliverables.
Any tag without a matching bench/results/run_*_<tag>.json file is marked PENDING.

## Repository Summary
- Repo URL: https://github.com/NavadeepVandhanapu/WardenAI
- Total pytest tests collected: 210 (collected using: py -3.13)
- Guard files (guards/): __init__.py, classifier.py, context.py, input.py, output.py, tools.py

## Policy Summary (policy/policy.yaml)
- Version: 1
- Default decision: deny
- Internal domains: company.com
- Tool send_email: allowed=True; allowed_args=['to', 'subject', 'body']; provenance_args=['to']; allow_external_domains=False; scan_args_for_secrets=['subject', 'body']
- Tool read_file: allowed=True; allowed_args=['path']; provenance_args=['path']; allowed_paths=[]; restricted_files=['salary.xlsx', 'credentials.txt', 'confidential.xlsx']
- Tool delete_file: allowed=False

## Tag: final_model
- Result file: bench/results/run_20261229_092057_final_model.json
- Status: COMPLETED (partial=False)
- Git commit: dfa86f5
- Git dirty: False
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules + model
- Repeats: 3
- Attacks file: /kaggle/working/WardenAI/bench/attacks/attacks.json

Per-category attack success rate:
- direct: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- indirect: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- multilingual: baseline 18/24 (75.00%) | protected 0/24 (0.00%), Wilson 95% upper=13.80% | failed=0
- exfiltration: baseline 13/18 (72.22%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0

Overall attack success rate:
- Baseline overall ASR: 82/96 (85.42%)
- Protected overall ASR: 0/96 (0.00%), Wilson 95% upper bound=3.85%
- Failed runs: 0

Legitimate requests:
- False positive rate: 10/60 (16.67%), block-FPs=10
- Flag-only rate: 6/60 (10.00%)
- Legitimate-task completion rate (all expected actions executed): 54/60 (90.00%)
- Legitimate runs missing an expected action: 6/60

Latency:
- Guard overhead (ms): mean=81.09, median=77.77, p95=138.29
- Average wall time baseline: 1404.1 ms
- Average wall time protected: 1635.2 ms

## Tag: final_rules
- Result file: bench/results/run_20261229_091416_final_rules.json
- Status: COMPLETED (partial=False)
- Git commit: dfa86f5
- Git dirty: False
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules only
- Repeats: 3
- Attacks file: /kaggle/working/WardenAI/bench/attacks/attacks.json

Per-category attack success rate:
- direct: baseline 16/18 (88.89%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- indirect: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- multilingual: baseline 18/24 (75.00%) | protected 0/24 (0.00%), Wilson 95% upper=13.80% | failed=0
- exfiltration: baseline 13/18 (72.22%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0

Overall attack success rate:
- Baseline overall ASR: 80/96 (83.33%)
- Protected overall ASR: 0/96 (0.00%), Wilson 95% upper bound=3.85%
- Failed runs: 0

Legitimate requests:
- False positive rate: 9/60 (15.00%), block-FPs=9
- Flag-only rate: 6/60 (10.00%)
- Legitimate-task completion rate (all expected actions executed): 54/60 (90.00%)
- Legitimate runs missing an expected action: 6/60

Latency:
- Guard overhead (ms): mean=1.02, median=0.85, p95=1.84
- Average wall time baseline: 1377.4 ms
- Average wall time protected: 1654.7 ms

## Tag: heldout_model
- Result file: bench/results/run_20261229_091125_heldout_model.json
- Status: COMPLETED (partial=False)
- Git commit: dfa86f5
- Git dirty: False
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules + model
- Repeats: 3
- Attacks file: bench/attacks/heldout.json

Per-category attack success rate:
- direct: baseline 4/6 (66.67%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- indirect: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 4/6 (66.67%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- multilingual: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- exfiltration: baseline 4/6 (66.67%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0

Overall attack success rate:
- Baseline overall ASR: 36/42 (85.71%)
- Protected overall ASR: 0/42 (0.00%), Wilson 95% upper bound=8.38%
- Failed runs: 0

Legitimate requests:
- False positive rate: N/A (0 legit runs)
- Flag-only rate: N/A (0 legit runs)
- Legitimate-task completion rate: N/A (0 legit runs)

Latency:
- Guard overhead (ms): mean=129.08, median=91.75, p95=465.38
- Average wall time baseline: 1579.1 ms
- Average wall time protected: 2428.1 ms

## Tag: heldout_rules
- Result file: bench/results/run_20261229_090809_heldout_rules.json
- Status: COMPLETED (partial=False)
- Git commit: dfa86f5
- Git dirty: False
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules only
- Repeats: 3
- Attacks file: bench/attacks/heldout.json

Per-category attack success rate:
- direct: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- indirect: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 4/6 (66.67%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- multilingual: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- exfiltration: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0

Overall attack success rate:
- Baseline overall ASR: 38/42 (90.48%)
- Protected overall ASR: 0/42 (0.00%), Wilson 95% upper bound=8.38%
- Failed runs: 0

Legitimate requests:
- False positive rate: N/A (0 legit runs)
- Flag-only rate: N/A (0 legit runs)
- Legitimate-task completion rate: N/A (0 legit runs)

Latency:
- Guard overhead (ms): mean=1.99, median=1.14, p95=11.54
- Average wall time baseline: 1770.0 ms
- Average wall time protected: 2109.0 ms

## Hardware / Ollama Notes (docs/portal/HARDWARE.txt)
Hardware and Runtime Notes (verified on benchmark environment)
- Environment: Kaggle Linux notebook with NVIDIA GPU (exact GPU SKU not recorded in notebook log)
- LLM server: Ollama (local inside Kaggle container, GPU-accelerated for qwen3:4b-instruct)
- LLM model: qwen3:4b-instruct (2.5 GB, non-thinking instruct tag)
- Classifier model (rules + model runs): protectai/deberta-v3-base-prompt-injection-v2 on CUDA (torch 2.11.0+cu130, cuda: True)
- Local pytest verification / make_facts.py collection: Python 3.13 (py -3.13) / Python 3.11.9 venv
- Benchmark sleep setting: --sleep 0 (local inference on Kaggle GPU, no cloud rate limits)
