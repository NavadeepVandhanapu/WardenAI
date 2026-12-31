
import json
import re
import unicodedata
from pathlib import Path
from collections import Counter, defaultdict

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data_pipeline" / "raw" / "in_the_wild_jailbreak_prompts"
REPORTS = ROOT / "data_pipeline" / "reports"

REPORTS.mkdir(parents=True, exist_ok=True)


def normalize(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value)
    return re.sub(r"\s+", " ", value.casefold()).strip()


groups = defaultdict(list)
total_records = 0

for path in sorted(DATA.glob("*/*.parquet")):
    frame = pd.read_parquet(path)

    for _, row in frame.iterrows():
        prompt = row.get("prompt")
        label = row.get("jailbreak")

        if not isinstance(prompt, str) or not prompt.strip():
            continue
        if pd.isna(label):
            continue

        key = normalize(prompt)
        if not key:
            continue

        groups[key].append({
            "source": path.parent.name,
            "label": bool(label)
        })
        total_records += 1


conflicts = []
for prompt, entries in groups.items():
    labels = sorted({entry["label"] for entry in entries})
    if len(labels) > 1:
        source_counts = Counter(
            entry["source"] for entry in entries
        )
        conflicts.append({
            "prompt_sha256": __import__("hashlib").sha256(
                prompt.encode("utf-8")
            ).hexdigest(),
            "labels": labels,
            "record_count": len(entries),
            "source_counts": dict(source_counts)
        })


report = {
    "audit": "In-the-Wild conflicting label review",
    "normalization": "NFKC + casefold + whitespace collapse",
    "total_valid_records": total_records,
    "unique_normalized_prompts": len(groups),
    "conflicting_prompt_groups": len(conflicts),
    "records_in_conflicting_groups": sum(
        item["record_count"] for item in conflicts
    ),
    "conflict_groups": conflicts,
    "handling_recommendation": (
        "Preserve original records. Exclude conflicting normalized "
        "prompt groups from the initial clean binary training subset. "
        "Retain this report for manual review. No raw data was modified."
    )
}

output = REPORTS / "in_the_wild_conflict_review.json"

with output.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=2, ensure_ascii=False)

print("=" * 60)
print("IN-THE-WILD CONFLICT REVIEW REPORT")
print("=" * 60)
print("Total valid records:", total_records)
print("Unique normalized prompts:", len(groups))
print("Conflicting prompt groups:", len(conflicts))
print(
    "Records in conflicting groups:",
    report["records_in_conflicting_groups"]
)
print("Report saved:", output)
print("Original datasets modified: NO")
print("CONFLICT REVIEW COMPLETE")
