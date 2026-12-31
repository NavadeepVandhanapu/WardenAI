# WardenAI ? Phase 4 Handover Report

## Status

- Preparation status: SUCCESS
- Final validation: PASS
- Total input records: 26575
- Unique normalized groups: 19917
- Final records: 19869
- Duplicate groups detected: 5906
- Conflicting groups excluded: 48
- Validation issues: 0

## Final splits

| Split | Records |
|---|---:|
| train | 15786 |
| validation | 1961 |
| test | 2122 |

## Source-wise label totals

| Dataset | Benign (0) | Attack (1) |
|---|---:|---:|
| Deepset | 399 | 258 |
| Hinglish | 1113 | 1290 |
| In-the-Wild | 13625 | 1391 |
| LLMail | 135 | 1658 |

## Generated files

- `data_pipeline/unified/train.jsonl`
- `data_pipeline/unified/validation.jsonl`
- `data_pipeline/unified/test.jsonl`
- `data_pipeline/unified/phase4_preparation_report.json`
- `data_pipeline/unified/phase4_conflicts.json`
- `data_pipeline/unified/phase4_final_validation.json`
- `data_pipeline/unified/dataset_schema.md`

## Preparation decisions

- Deepset and Hinglish official test records were retained in test.
- A deterministic validation subset was reserved from eligible training records.
- In-the-Wild and LLMail were incorporated using their verified labels.
- Identical normalized prompts were grouped to prevent cross-split duplication.
- Conflicting-label groups were excluded.
- Original raw datasets were not modified.

## Important limitations and next steps

- Source datasets have different task definitions; jailbreak detection and prompt-injection detection are related but not identical.
- The combined dataset has source-dependent label imbalance.
- Evaluate performance separately by source, not only by aggregate metrics.
- Consider class weighting and source-aware evaluation during training.
- Review dataset licenses and redistribution restrictions before uploading to Kaggle.
- Aya, MultiJail, OR-Bench, JBB, BIPIA and AgentDojo remain specialized evaluation resources, not part of this binary training dataset.
- Review model performance, false positives, false negatives and threshold calibration in later phases.

## Phase 4 conclusion

Dataset preparation and final structural validation passed. The unified dataset is ready for controlled model-training preparation. This does not yet establish model accuracy or cross-dataset generalization.
