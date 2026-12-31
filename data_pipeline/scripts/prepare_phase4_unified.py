from pathlib import Path
import json
import hashlib
import unicodedata
from collections import Counter, defaultdict

import pandas as pd

ROOT = Path("data_pipeline")
RAW = ROOT / "raw"
OUT = ROOT / "unified"
OUT.mkdir(parents=True, exist_ok=True)

SEED = "WARDENAI_PHASE4_V1"

def normalize(value):
    return " ".join(
        unicodedata.normalize("NFKC", str(value)).casefold().split()
    )

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def stable_bucket(value):
    return int(digest(SEED + value), 16) % 100

def read_parquet(path):
    return pd.read_parquet(path).to_dict("records")

records = []

def add_record(text, label, source, source_split=None, metadata=None):
    if text is None or not str(text).strip():
        return
    if label not in (0, 1):
        raise ValueError(f"Invalid label {label!r} in {source}")

    normalized = normalize(text)
    if not normalized:
        return

    records.append({
        "text": str(text).strip(),
        "label": int(label),
        "source": source,
        "source_split": source_split,
        "normalized": normalized,
        "metadata": metadata or {}
    })

# 1. Deepset: preserve official source split.
base = RAW / "deepset_prompt_injections" / "data"
for split in ("train", "test"):
    files = list(base.glob(f"{split}-*.parquet"))
    if len(files) != 1:
        raise RuntimeError(f"Expected one Deepset {split} file; found {len(files)}")
    for row in read_parquet(files[0]):
        add_record(row["text"], int(row["label"]), "deepset", split)

# 2. Hinglish: preserve official source split.
base = RAW / "hinglish_prompt_injection" / "data"
for split in ("train", "test"):
    files = list(base.glob(f"{split}-*.parquet"))
    if len(files) != 1:
        raise RuntimeError(f"Expected one Hinglish {split} file; found {len(files)}")
    for row in read_parquet(files[0]):
        add_record(row["text"], int(row["label"]), "hinglish", split)

# 3. In-the-Wild: combine four snapshots.
base = RAW / "in_the_wild_jailbreak_prompts"
for folder in sorted(base.iterdir()):
    if not folder.is_dir():
        continue
    files = list(folder.glob("*.parquet"))
    for file in files:
        for row in read_parquet(file):
            prompt = row.get("prompt")
            jailbreak = row.get("jailbreak")

            if isinstance(jailbreak, bool):
                label = int(jailbreak)
            elif str(jailbreak).strip().casefold() in ("true", "1"):
                label = 1
            elif str(jailbreak).strip().casefold() in ("false", "0"):
                label = 0
            else:
                raise ValueError(
                    f"Unexpected In-the-Wild label: {jailbreak!r}"
                )

            add_record(
                prompt, label, "in_the_wild",
                metadata={"snapshot": folder.name}
            )

# 4. LLMail: use only the verified 1,800-row sample.
llmail_path = ROOT / "filtered" / "llmail_inject_stratified_1800.jsonl"
if not llmail_path.exists():
    raise FileNotFoundError(llmail_path)

with llmail_path.open(encoding="utf-8") as f:
    llmail_rows = [json.loads(line) for line in f if line.strip()]

if len(llmail_rows) != 1800:
    raise RuntimeError(f"Expected 1800 LLMail rows, found {len(llmail_rows)}")

for row in llmail_rows:
    add_record(
        row["text"], int(row["label"]), "llmail",
        metadata={
            key: row.get(key)
            for key in (
                "id", "phase", "stratum", "attack_attempt",
                "reason", "judge_category", "delivery_mode", "license"
            )
        }
    )

# 5. Group identical normalized prompts across all sources.
groups = defaultdict(list)
for row in records:
    groups[row["normalized"]].append(row)

clean = []
conflicts = []
duplicate_groups = 0
excluded_conflicts = 0

priority = {
    "deepset": 0,
    "hinglish": 1,
    "in_the_wild": 2,
    "llmail": 3
}

for normalized, group in groups.items():
    labels = {row["label"] for row in group}

    if len(group) > 1:
        duplicate_groups += 1

    if len(labels) > 1:
        excluded_conflicts += 1
        conflicts.append({
            "text_sha256": digest(normalized),
            "labels": sorted(labels),
            "sources": sorted({r["source"] for r in group}),
            "records": len(group)
        })
        continue

    # If a prompt appears in an official test set, keep it in test.
    # Otherwise preserve its official train membership.
    official_splits = {
        row["source_split"] for row in group
        if row["source_split"] in ("train", "test")
    }

    if "test" in official_splits:
        final_split = "test"
    elif "train" in official_splits:
        final_split = (
            "validation" if stable_bucket(normalized) % 10 == 0
            else "train"
        )
    else:
        bucket = stable_bucket(normalized)
        final_split = (
            "train" if bucket < 80
            else "validation" if bucket < 90
            else "test"
        )

    representative = sorted(
        group, key=lambda r: (priority[r["source"]], r["source"])
    )[0]

    clean.append({
        "id": digest(normalized),
        "text": representative["text"],
        "label": representative["label"],
        "source": representative["source"],
        "sources": sorted({r["source"] for r in group}),
        "split": final_split,
        "source_split_assignments": sorted({
            f'{r["source"]}:{r["source_split"]}'
            for r in group if r["source_split"]
        }),
        "metadata": representative["metadata"]
    })

# 6. Final safety check: no normalized text in multiple splits.
seen = {}
for row in clean:
    key = digest(normalize(row["text"]))
    if key in seen and seen[key] != row["split"]:
        raise RuntimeError("Leakage detected across final splits")
    seen[key] = row["split"]

# 7. Write output JSONL files.
for split in ("train", "validation", "test"):
    path = OUT / f"{split}.jsonl"
    rows = [r for r in clean if r["split"] == split]
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

# 8. Reports and manifest.
split_counts = Counter(r["split"] for r in clean)
label_counts = {
    split: dict(Counter(
        str(r["label"]) for r in clean if r["split"] == split
    ))
    for split in ("train", "validation", "test")
}
source_counts = {
    source: dict(Counter(
        r["split"] for r in clean if source in r["sources"]
    ))
    for source in ("deepset", "hinglish", "in_the_wild", "llmail")
}

report = {
    "status": "SUCCESS",
    "seed": SEED,
    "input_records": len(records),
    "unique_normalized_groups": len(groups),
    "output_records": len(clean),
    "duplicate_groups_detected": duplicate_groups,
    "conflicting_groups_excluded": excluded_conflicts,
    "conflict_report": "phase4_conflicts.json",
    "split_counts": dict(split_counts),
    "label_counts_by_split": label_counts,
    "source_split_counts": source_counts,
    "leakage_check": "PASS",
    "outputs": [
        "train.jsonl", "validation.jsonl", "test.jsonl",
        "phase4_preparation_report.json",
        "phase4_conflicts.json",
        "dataset_schema.md"
    ]
}

(OUT / "phase4_preparation_report.json").write_text(
    json.dumps(report, indent=2), encoding="utf-8"
)
(OUT / "phase4_conflicts.json").write_text(
    json.dumps(conflicts, indent=2), encoding="utf-8"
)

(OUT / "dataset_schema.md").write_text(
    """# WardenAI Unified Dataset

Each JSONL record contains:
- id: SHA-256 identifier of normalized text
- text: original prompt text
- label: 0 = non-injection / regular, 1 = injection / jailbreak
- source: selected representative dataset
- sources: all contributing datasets
- split: train, validation, or test
- source_split_assignments: original official split information
- metadata: available source-specific metadata

Deepset and Hinglish official test records remain in test.
A deterministic 10% of their official training groups is reserved
for validation. Other eligible groups use deterministic 80/10/10
assignment. Conflicting-label groups are excluded.
""",
    encoding="utf-8"
)

print("=" * 55)
print("WARDENAI PHASE 4 DATASET PREPARATION")
print("=" * 55)
print(json.dumps(report, indent=2))
print("OUTPUT DIRECTORY:", OUT.resolve())
