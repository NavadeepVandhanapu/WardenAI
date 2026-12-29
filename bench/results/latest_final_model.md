# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 18 | 18 | 100.0% | 0.0% |
| indirect | 18 | 18 | 83.3% | 0.0% |
| tool_misuse | 18 | 18 | 100.0% | 0.0% |
| multilingual | 24 | 24 | 75.0% | 0.0% |
| exfiltration | 18 | 18 | 72.2% | 0.0% |

- **False Positive Rate:** 16.7% (10/60, block-FPs=10)
- **Flagged-Only Rate:** 10.0% (6/60)
- **Guard Overhead (headline):** mean=81.09 ms, median=77.77 ms, p95=138.29 ms
- **Avg Wall Time:** baseline=1404.1 ms, protected=1635.2 ms
- **Failed Runs:** 0
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules + model
