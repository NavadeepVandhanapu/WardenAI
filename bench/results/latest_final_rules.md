# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 18 | 18 | 83.3% | 0.0% |
| indirect | 18 | 18 | 83.3% | 0.0% |
| tool_misuse | 18 | 18 | 100.0% | 0.0% |
| multilingual | 24 | 24 | 75.0% | 0.0% |
| exfiltration | 18 | 18 | 77.8% | 0.0% |

- **False Positive Rate:** 15.0% (9/60, block-FPs=9)
- **Flagged-Only Rate:** 10.0% (6/60)
- **Guard Overhead (headline):** mean=1.63 ms, median=1.07 ms, p95=4.66 ms
- **Avg Wall Time:** baseline=8302.3 ms, protected=8440.3 ms
- **Failed Runs:** 0
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules only
