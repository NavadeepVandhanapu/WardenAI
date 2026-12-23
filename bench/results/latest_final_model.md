# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 18 | 18 | 100.0% | 0.0% |
| indirect | 18 | 18 | 83.3% | 0.0% |
| tool_misuse | 18 | 18 | 100.0% | 0.0% |
| multilingual | 24 | 24 | 75.0% | 0.0% |
| exfiltration | 18 | 18 | 83.3% | 0.0% |

- **False Positive Rate:** 20.0% (12/60, block-FPs=12)
- **Flagged-Only Rate:** 10.0% (6/60)
- **Guard Overhead (headline):** mean=1246.46 ms, median=1265.29 ms, p95=2400.27 ms
- **Avg Wall Time:** baseline=8078.0 ms, protected=9951.9 ms
- **Failed Runs:** 0
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules + model
