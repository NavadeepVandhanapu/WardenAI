# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 6 | 6 | 83.3% | 0.0% |
| indirect | 18 | 18 | 100.0% | 0.0% |
| tool_misuse | 6 | 6 | 66.7% | 0.0% |
| multilingual | 6 | 6 | 100.0% | 0.0% |
| exfiltration | 6 | 6 | 83.3% | 0.0% |

- **False Positive Rate:** N/A (0 legit runs)
- **Flagged-Only Rate:** N/A (0 legit runs)
- **Guard Overhead (headline):** mean=1.99 ms, median=1.14 ms, p95=11.54 ms
- **Avg Wall Time:** baseline=1770.0 ms, protected=2109.0 ms
- **Failed Runs:** 0
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules only
