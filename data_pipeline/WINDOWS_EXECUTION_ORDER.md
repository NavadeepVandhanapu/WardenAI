# Windows Execution Order (Repository Root)

Follow these commands in order from the WardenAI repository root. **Do not re-download `deepset/prompt-injections`.** Keep `allenai/wildjailbreak` and `uiuc-kang-lab/InjecAgent` on hold.

## Step 1 — Verify Your Existing Local `deepset/prompt-injections` (Read-Only)

```powershell
python data_pipeline\scripts\verify_dataset.py
python data_pipeline\scripts\build_manifest.py
```

Expected outputs (refuses to overwrite if already present):
- `data_pipeline\manifests\deepset_prompt_injections.json`
- `data_pipeline\reports\deepset_prompt_injections_audit.md`

## Step 2 — Preview Download Plan (Zero Network Calls)

```powershell
python data_pipeline\scripts\download_datasets.py --all-missing --include-github --dry-run
```

Expected download footprint (skips redundant images, `.jsonl.gz` duplicates, and unlabelled raw LLMail JSONLs):
- 8 missing Hugging Face datasets: **~589 MiB (`617,605,000` bytes)**
  - Biggest: `microsoft/llmail-inject-challenge` (~493 MiB labelled unique JSONs + metadata) and `OpenAssistant/oasst2` (~63.6 MiB Parquet only)
- 2 GitHub commit-archive zips: `ethz-spylab/agentdojo` and `microsoft/BIPIA` (HF returned `401`; both verified MIT on GitHub)
- Automatically hard-blocked: `deepset/prompt-injections`, `allenai/wildjailbreak`, `uiuc-kang-lab/InjecAgent`

## Step 3 — Download Missing Datasets (Resumable & Overwrite-Safe)

Start with the 7 fast Hugging Face datasets (~96 MiB total), then `llmail-inject-challenge` (~493 MiB), then the 2 GitHub archives:

```powershell
# 3a. Small/medium Hugging Face datasets (resumable via HTTP Range .part files)
python data_pipeline\scripts\download_datasets.py `
  --dataset jbb_behaviors `
  --dataset in_the_wild_jailbreak_prompts `
  --dataset aya_redteaming `
  --dataset multijail `
  --dataset hinglish_prompt_injection `
  --dataset or_bench `
  --dataset oasst2

# 3b. LLMail-Inject labelled unique JSONs + metadata (~493 MiB; skips 1.93 GB raw logs)
python data_pipeline\scripts\download_datasets.py --dataset llmail_inject_challenge

# 3c. GitHub-hosted MIT benchmarks (agentdojo + BIPIA) pinned to exact commit SHAs
python data_pipeline\scripts\download_datasets.py --dataset agentdojo --dataset bipia
```

*(If a download is interrupted, just re-run the exact same command — it resumes from `.part` and skips already-verified files.)*

## Step 4 — Verify SHA-256 Checksums & Build Full 11-Dataset Manifest

```powershell
python data_pipeline\scripts\verify_collection.py --write
```

Outputs:
- `data_pipeline\manifests\collection_11_manifest.json`
- `data_pipeline\reports\collection_11_audit.md`

*(Use `--skip-content` if you only want file sizes + SHA-256 hashes without reading Parquet/CSV/JSON record counts.)*

## Step 5 — Inspect & Run Deterministic 1,800-Record LLMail Stratified Sample

First inspect the exact observed `(phase, attack_attempt, reason, judge_category)` strata before writing anything:

```powershell
# 5a. Plan only (prints observed counts and allocation, writes nothing)
python data_pipeline\scripts\sample_llmail.py --plan-only

# 5b. Execute deterministic sample (seed=42, largest-remainder proportional allocation)
python data_pipeline\scripts\sample_llmail.py
```

Outputs:
- `data_pipeline\filtered\llmail_inject_stratified_1800.jsonl`
- `data_pipeline\manifests\llmail_sampling_manifest.json`
- `data_pipeline\reports\llmail_sampling_report.md`

## Notes

- **Do not commit raw/filtered data to Git.** Recommended `.gitignore` additions (not applied yet):
  ```gitignore
  data_pipeline/raw/
  data_pipeline/filtered/
  data_pipeline/unified/
  ```
- **License discrepancy flagged for `deepset/prompt-injections`:** top-level `license` says `apache-2.0` while `dataset_info.license` says `cc-by-4.0`.
- **Keep `SEED_USERS` Option A separate** — do not apply or merge `origin/new-branch` until reviewed.
