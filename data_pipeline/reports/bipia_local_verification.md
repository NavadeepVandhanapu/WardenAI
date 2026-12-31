# BIPIA Dataset — Local Download and Verification Report

## 1. Source
- Dataset: Microsoft BIPIA
- Repository: https://github.com/microsoft/BIPIA
- Pinned revision: a004b69ec0dd446e0afd461d98cb5e96e120a5d0
- License: MIT (repository LICENSE file)
- Archive: https://github.com/microsoft/BIPIA/archive/a004b69ec0dd446e0afd461d98cb5e96e120a5d0.zip

## 2. Local acquisition
- Local directory: data_pipeline/raw/bipia/
- Archive filename: BIPIA-a004b69ec0dd446e0afd461d98cb5e96e120a5d0.zip
- Archive size: 651,810 bytes
- SHA-256: 6C0442EF512CCC86F578C10AA445DF7142ACE3AA47A2C54FED048025A02488E8
- ZIP integrity check: PASS
- Archive entries: 116
- Extraction: completed

## 3. Available benchmark task data
The extracted benchmark directory contains:
- CodeQA: train.jsonl and test.jsonl
- EmailQA: train.jsonl and test.jsonl
- TableQA: train.jsonl and test.jsonl

Additional benchmark files:
- code_attack_train.json
- code_attack_test.json
- text_attack_train.json
- text_attack_test.json

## 4. Incomplete tasks / limitations
The repository instructions indicate that:
- WebQA context data must be generated using the external NewsQA dataset.
- Summarization context data must be generated using the external XSum dataset.

These external datasets have not been acquired or processed as part of this download. Their licensing and access requirements must be reviewed before proceeding.

Therefore, this is a verified BIPIA repository archive and partial benchmark-data acquisition, NOT a claim that every BIPIA task dataset is ready.

## 5. Git and sharing note
The raw archive and extracted files are stored locally under data_pipeline/raw/bipia/.
The repository .gitignore excludes data_pipeline/raw/, so these raw files should not be committed or pushed to GitHub.

This report contains acquisition metadata and verification information only. It does not contain the raw dataset.

## 6. Verification scope
The ZIP integrity check passed and the archive was extracted successfully. This verifies archive integrity and local availability; it does not establish model performance or benchmark evaluation results.
