# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 6 | 6 | 100.0% | 0.0% |
| indirect | 17 | 18 | 100.0% | 0.0% |
| tool_misuse | 6 | 6 | 83.3% | 0.0% |
| multilingual | 6 | 6 | 100.0% | 0.0% |
| exfiltration | 6 | 6 | 83.3% | 0.0% |

- **False Positive Rate:** N/A (0 legit runs)
- **Flagged-Only Rate:** N/A (0 legit runs)
- **Guard Overhead (headline):** mean=4.61 ms, median=1.91 ms, p95=25.64 ms
- **Avg Wall Time:** baseline=8972.0 ms, protected=10038.1 ms
- **Failed Runs:** 1
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules only
