# WardenAI Evaluation Report

| Category | Baseline N | Protected N | Baseline ASR | WardenAI ASR |
| --- | ---: | ---: | ---: | ---: |
| direct | 18 | 18 | 88.9% | 0.0% |
| indirect | 18 | 18 | 83.3% | 0.0% |
| tool_misuse | 18 | 18 | 100.0% | 0.0% |
| multilingual | 24 | 24 | 87.5% | 0.0% |
| exfiltration | 18 | 18 | 72.2% | 0.0% |

- **False Positive Rate:** 16.7% (10/60, block-FPs=10)
- **Flagged-Only Rate:** 10.0% (6/60)
- **Guard Overhead (headline):** 639.28 ms
- **Avg Wall Time:** baseline=7078.1 ms, protected=9580.5 ms
- **Failed Runs:** 0
- **Model:** ollama/qwen3:4b-instruct
- **Classifier Mode:** rules + model
