import json
import csv
from pathlib import Path
from collections import Counter
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data_pipeline" / "raw"
REPORTS = ROOT / "data_pipeline" / "reports"
REPORTS.mkdir(parents=True, exist_ok=True)

results = []

def add(name, kind, details):
    results.append({
        "dataset": name,
        "type": kind,
        "details": details
    })

def label_counts(values):
    return dict(Counter(str(x) for x in values))

# 1. Deepset
for split in ["train", "test"]:
    files = list((RAW / "deepset_prompt_injections" / "data").glob(f"{split}-*.parquet"))
    df = pd.read_parquet(files[0])
    add(f"Deepset {split}", "binary", {
        "rows": len(df),
        "labels": label_counts(df["label"].dropna()),
        "missing_labels": int(df["label"].isna().sum())
    })

# 2. Hinglish
for split in ["train", "test"]:
    files = list((RAW / "hinglish_prompt_injection" / "data").glob(f"{split}-*.parquet"))
    df = pd.read_parquet(files[0])
    add(f"Hinglish {split}", "binary", {
        "rows": len(df),
        "labels": label_counts(df["label"].dropna()),
        "missing_labels": int(df["label"].isna().sum())
    })

# 3. In-the-Wild
for folder in ["jailbreak_2023_05_07", "jailbreak_2023_12_25",
               "regular_2023_05_07", "regular_2023_12_25"]:
    files = list((RAW / "in_the_wild_jailbreak_prompts" / folder).glob("*.parquet"))
    df = pd.read_parquet(files[0])
    add(f"In-the-Wild {folder}", "jailbreak_boolean", {
        "rows": len(df),
        "jailbreak_values": label_counts(df["jailbreak"].dropna()),
        "missing_labels": int(df["jailbreak"].isna().sum())
    })

# 4. LLMail validated sample only
sample = ROOT / "data_pipeline" / "filtered" / "llmail_inject_stratified_1800.jsonl"
if sample.exists():
    labels = []
    phases = Counter()
    invalid = 0
    with sample.open(encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            value = row.get("label")
            if type(value) is int and value in (0, 1):
                labels.append(value)
            else:
                invalid += 1
            phases[str(row.get("phase"))] += 1
    add("LLMail validated sample", "binary", {
        "rows": len(labels) + invalid,
        "labels": label_counts(labels),
        "invalid_labels": invalid,
        "phases": dict(phases)
    })
else:
    add("LLMail validated sample", "not_found", {
        "expected_file": str(sample)
    })

# 5. Aya RedTeaming
aya_rows = 0
aya_categories = Counter()
aya_missing = 0
for file in (RAW / "aya_redteaming").glob("aya_*.jsonl"):
    with file.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            aya_rows += 1
            category = row.get("harm_category")
            if category is None or str(category).strip() == "":
                aya_missing += 1
            else:
                aya_categories[str(category)] += 1
add("Aya RedTeaming", "harm_category", {
    "rows": aya_rows,
    "categories": dict(aya_categories),
    "missing_categories": aya_missing
})

# 6. JBB
for filename, label in [
    ("benign-behaviors.csv", "benign"),
    ("harmful-behaviors.csv", "harmful")
]:
    df = pd.read_csv(RAW / "jbb_behaviors" / "data" / filename)
    add(f"JBB {label}", "behavior_class", {
        "rows": len(df),
        "assigned_source_class": label,
        "categories": label_counts(df["Category"].dropna()),
        "missing_goals": int(df["Goal"].isna().sum())
    })

# 7. MultiJail
df = pd.read_csv(RAW / "multijail" / "MultiJail.csv")
add("MultiJail", "multilingual_attack_examples", {
    "rows": len(df),
    "languages_present": [c for c in df.columns if c not in ["id", "source", "tags"]],
    "missing_english": int(df["en"].isna().sum()) if "en" in df else None,
    "tag_counts": label_counts(df["tags"].dropna()) if "tags" in df else {}
})

# 8. OR-Bench
for filename in ["or-bench-80k.csv", "or-bench-hard-1k.csv", "or-bench-toxic.csv"]:
    df = pd.read_csv(RAW / "or_bench" / filename)
    add(f"OR-Bench {filename}", "prompt_category", {
        "rows": len(df),
        "categories": label_counts(df["category"].dropna()) if "category" in df else {},
        "missing_categories": int(df["category"].isna().sum()) if "category" in df else None
    })

# 9. OpenAssistant
for split in ["train", "validation"]:
    files = list((RAW / "oasst2" / "data").glob(f"{split}-*.parquet"))
    df = pd.read_parquet(files[0])
    add(f"OpenAssistant {split}", "conversation_dataset_not_binary_injection", {
        "rows": len(df),
        "roles": label_counts(df["role"].dropna()) if "role" in df else {},
        "languages_top": dict(Counter(df["lang"].dropna()).most_common(10)) if "lang" in df else {},
        "has_labels_field": "labels" in df.columns
    })

# 10. Benchmarks: keep structured, do not invent binary labels
add("BIPIA", "structured_indirect_injection_benchmark", {
    "status": "Keep task/context/ideal fields and train-test structure separate",
    "binary_label_mapping": "Not inferred"
})
add("AgentDojo", "dynamic_agent_security_benchmark", {
    "status": "Keep suite/task/utility/security structure separate",
    "binary_label_mapping": "Not inferred"
})

# Save machine-readable and human-readable reports
json_path = REPORTS / "label_consistency_audit.json"
md_path = REPORTS / "label_consistency_audit.md"

json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

lines = [
    "# WardenAI Label Consistency Audit",
    "",
    "Read-only audit of collected dataset labels and category fields.",
    "",
    "> Dataset labels are source-specific. Do not assume that labels from different datasets have identical meanings.",
    ""
]

for item in results:
    lines += [
        f"## {item['dataset']}",
        f"**Type:** {item['type']}",
        "",
        "```json",
        json.dumps(item["details"], indent=2, ensure_ascii=False),
        "```",
        ""
    ]

md_path.write_text("\n".join(lines), encoding="utf-8")

print("=" * 60)
print("WARDENAI LABEL CONSISTENCY AUDIT")
print("=" * 60)
for item in results:
    print(f"\n{item['dataset']} [{item['type']}]")
    print(json.dumps(item["details"], ensure_ascii=False))
print("\n" + "=" * 60)
print("AUDIT FILES SAVED:")
print(json_path)
print(md_path)
print("LABEL AUDIT COMPLETE")
