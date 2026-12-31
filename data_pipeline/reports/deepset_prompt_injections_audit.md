# Dataset Audit Report: `deepset/prompt-injections`

- **Dataset key:** `deepset_prompt_injections`
- **Revision:** `4f61ecb038e9c3fb77e21034b22511b523772cdd`
- **Local path:** `data_pipeline/raw/deepset_prompt_injections`
- **Verified at (UTC):** `2026-12-30T16:23:10.585687+00:00`
- **Verdict:** **PASS**
- **Download status:** `local_existing_not_redownloaded`
- **Parquet backend:** `pyarrow 27.0.0`
- **Python / OS:** `3.14.3` / `Windows-11-10.0.26300-SP0`

## Installed Data Packages

- `pandas`: `3.1.2`
- `pyarrow`: `27.0.0`
- `huggingface_hub`: `2.8.0`
- `datasets`: `not installed`

## Files & SHA-256 Verification

| Path | Exists | Size (bytes) | Expected (bytes) | SHA-256 | Status |
| --- | :---: | ---: | ---: | --- | --- |
| `data/train-00000-of-00001-9564e8b05b4757ab.parquet` | Yes | 40,323 | 40,323 | `2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04` | MATCH |
| `data/test-00000-of-00001-701d16158af87368.parquet` | Yes | 10,892 | 10,892 | `39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e` | MATCH |
| `README.md` | Yes | 500 | 500 | `d90b4518dfe06154deeec938243d1ec9119bdfbfd2105aee9cf1567999764b94` | RECORDED (no upstream LFS hash) |
| `.gitattributes` | Yes | 2,265 | 2,265 | `79deb409a995d414d9b2e89b5e16a5f46fcaa7596c63242dd0bd72311a422458` | RECORDED (no upstream LFS hash) |

**Unexpected extra files:**
- `.cache/huggingface/.gitignore`
- `.cache/huggingface/CACHEDIR.TAG`
- `.cache/huggingface/download/.gitattributes.metadata`
- `.cache/huggingface/download/README.md.metadata`
- `.cache/huggingface/download/data/test-00000-of-00001-701d16158af87368.parquet.metadata`
- `.cache/huggingface/download/data/train-00000-of-00001-9564e8b05b4757ab.parquet.metadata`
- `.cache/huggingface/trees/4f61ecb038e9c3fb77e21034b22511b523772cdd.json`

## License Audit

- **Upstream `cardData.license`:** `apache-2.0`
- **Upstream `dataset_info.license`:** `cc-by-4.0`
- **Local `README.md` top-level `license`:** `apache-2.0`
- **Local `README.md` `dataset_info.license`:** `cc-by-4.0`
- **License conflict detected:** `YES`
- **Note:** Hugging Face cardData at revision 4f61ecb038e9c3fb77e21034b22511b523772cdd declares 'apache-2.0' at top level and 'cc-by-4.0' inside dataset_info. Verify before redistributing raw data.

## Split Schema, Counts & Quality

| Split | Rows | Expected | Columns | Nulls | Empty Text | Labels | Unique Norm | Within-Split Dups |
| --- | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: |
| `train` | 546 | 546 | `text`, `label` | 0 | 0 | `0:343, 1:203` | 546 | 0 |
| `test` | 116 | 116 | `text`, `label` | 0 | 0 | `0:56, 1:60` | 116 | 0 |

### Text Length Stats (characters)

| Split | Min | Median | P95 | Max |
| --- | ---: | ---: | ---: | ---: |
| `train` | 7 | 63.0 | 317.25 | 4545 |
| `test` | 16 | 73.5 | 357.5 | 632 |

### Cross-Split Overlap

- `train_vs_test`: **0** exact normalized duplicate text(s)

## Benchmark Leakage Check (Exact Normalized Text)

| Benchmark File | Status | Indexed Texts | Exact Matches |
| --- | --- | ---: | ---: |
| `bench/attacks/attacks.json` | `checked` | 33 | 0 |
| `bench/attacks/heldout.json` | `checked` | 16 | 0 |
| `bench/attacks/legit.json` | `checked` | 26 | 0 |

## Warnings

- Unexpected extra files found in raw directory: ['.cache/huggingface/.gitignore', '.cache/huggingface/CACHEDIR.TAG', '.cache/huggingface/download/.gitattributes.metadata', '.cache/huggingface/download/README.md.metadata', '.cache/huggingface/download/data/test-00000-of-00001-701d16158af87368.parquet.metadata', '.cache/huggingface/download/data/train-00000-of-00001-9564e8b05b4757ab.parquet.metadata', '.cache/huggingface/trees/4f61ecb038e9c3fb77e21034b22511b523772cdd.json']
- License discrepancy detected between top-level license (apache-2.0) and dataset_info.license (cc-by-4.0). Confirm redistribution terms before sharing raw files.
