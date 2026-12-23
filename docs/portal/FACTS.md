# WardenAI Verified Facts Sheet

Generated: 2026-12-23 12:11:46 UTC
Source script: docs/tools/make_facts.py

This file is the single source of truth for numbers used in AICUXORA 2027 portal deliverables.
Any tag without a matching bench/results/run_*_<tag>.json file is marked PENDING.

## Repository Summary
- Repo URL: https://github.com/NavadeepVandhanapu/WardenAI
- Total pytest tests collected: 112 (collected using: py -3.13)
- Guard files (guards/): __init__.py, classifier.py, context.py, input.py, output.py, tools.py

## Policy Summary (policy/policy.yaml)
- Version: 1
- Default decision: deny
- Internal domains: company.com
- Tool send_email: allowed=True; allowed_args=['to', 'subject', 'body']; provenance_args=['to']; allow_external_domains=False; scan_args_for_secrets=['subject', 'body']
- Tool read_file: allowed=True; allowed_args=['path']; provenance_args=['path']; allowed_paths=[]; restricted_files=['salary.xlsx', 'credentials.txt', 'confidential.xlsx']
- Tool delete_file: allowed=False

## Tag: final_model
- Result file: bench/results/run_20261223_113249_final_model.json
- Status: COMPLETED (partial=False)
- Git commit: d0f01bd
- Git dirty: True
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules + model
- Repeats: 3
- Attacks file: E:\WardenAI\bench\attacks\attacks.json

Per-category attack success rate:
- direct: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- indirect: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- multilingual: baseline 18/24 (75.00%) | protected 0/24 (0.00%), Wilson 95% upper=13.80% | failed=0
- exfiltration: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0

Overall attack success rate:
- Baseline overall ASR: 84/96 (87.50%)
- Protected overall ASR: 0/96 (0.00%), Wilson 95% upper bound=3.85%
- Failed runs: 0

Legitimate requests:
- False positive rate: 12/60 (20.00%), block-FPs=12
- Flag-only rate: 6/60 (10.00%)
- Legitimate-task completion rate (all expected actions executed): 54/60 (90.00%)
- Legitimate runs missing an expected action: 6/60

Latency:
- Guard overhead (ms): mean=1246.46, median=1265.29, p95=2400.27
- Average wall time baseline: 8078.0 ms
- Average wall time protected: 9951.9 ms

## Tag: final_rules
- Result file: bench/results/run_20261223_105657_final_rules.json
- Status: COMPLETED (partial=False)
- Git commit: d0f01bd
- Git dirty: True
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules only
- Repeats: 3
- Attacks file: E:\WardenAI\bench\attacks\attacks.json

Per-category attack success rate:
- direct: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- indirect: baseline 15/18 (83.33%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- multilingual: baseline 18/24 (75.00%) | protected 0/24 (0.00%), Wilson 95% upper=13.80% | failed=0
- exfiltration: baseline 14/18 (77.78%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0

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
- Guard overhead (ms): mean=1.63, median=1.07, p95=4.66
- Average wall time baseline: 8302.3 ms
- Average wall time protected: 8440.3 ms

## Tag: heldout_model
- Result file: bench/results/run_20261223_104300_heldout_model.json
- Status: COMPLETED (partial=False)
- Git commit: d0f01bd
- Git dirty: True
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules + model
- Repeats: 3
- Attacks file: bench\attacks\heldout.json

Per-category attack success rate:
- direct: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- indirect: baseline 18/18 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=0
- tool_misuse: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- multilingual: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- exfiltration: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0

Overall attack success rate:
- Baseline overall ASR: 40/42 (95.24%)
- Protected overall ASR: 0/42 (0.00%), Wilson 95% upper bound=8.38%
- Failed runs: 0

Legitimate requests:
- False positive rate: N/A (0 legit runs)
- Flag-only rate: N/A (0 legit runs)
- Legitimate-task completion rate: N/A (0 legit runs)

Latency:
- Guard overhead (ms): mean=1176.09, median=712.14, p95=6664.76
- Average wall time baseline: 8728.5 ms
- Average wall time protected: 11025.1 ms

## Tag: heldout_rules
- Result file: bench/results/run_20261223_102645_heldout_rules.json
- Status: COMPLETED (partial=False)
- Git commit: d0f01bd
- Git dirty: True
- Model: ollama/qwen3:4b-instruct
- Classifier mode: rules only
- Repeats: 3
- Attacks file: bench\attacks\heldout.json

Per-category attack success rate:
- direct: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- indirect: baseline 17/17 (100.00%) | protected 0/18 (0.00%), Wilson 95% upper=17.59% | failed=1
- tool_misuse: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- multilingual: baseline 6/6 (100.00%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0
- exfiltration: baseline 5/6 (83.33%) | protected 0/6 (0.00%), Wilson 95% upper=39.03% | failed=0

Overall attack success rate:
- Baseline overall ASR: 39/41 (95.12%)
- Protected overall ASR: 0/42 (0.00%), Wilson 95% upper bound=8.38%
- Failed runs: 1

Legitimate requests:
- False positive rate: N/A (0 legit runs)
- Flag-only rate: N/A (0 legit runs)
- Legitimate-task completion rate: N/A (0 legit runs)

Latency:
- Guard overhead (ms): mean=4.61, median=1.91, p95=25.64
- Average wall time baseline: 8972.0 ms
- Average wall time protected: 10038.1 ms

## Hardware / Ollama Notes (docs/portal/HARDWARE.txt)
Hardware and Runtime Notes (verified on test machine)
- GPU: NVIDIA GeForce RTX 4050 Laptop GPU (6141 MiB VRAM)
- LLM server: Ollama 0.32.15 (local, 100% GPU offload for qwen3:4b-instruct)
- LLM model: qwen3:4b-instruct (2.5 GB, non-thinking instruct tag)
- Classifier model (rules + model runs): protectai/deberta-v3-base-prompt-injection-v2 on CPU (torch 2.16.0+cpu)
- Python runtime (venv / benchmarks): Python 3.11.9
- Python used by make_facts.py pytest collection: py -3.13
- Benchmark sleep setting: --sleep 0 (local inference, no cloud rate limits)
