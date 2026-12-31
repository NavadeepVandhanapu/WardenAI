
import csv
import json
import re
import unicodedata
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data_pipeline" / "raw"
FILTERED = ROOT / "data_pipeline" / "filtered"
REPORTS = ROOT / "data_pipeline" / "reports"

REPORTS.mkdir(parents=True, exist_ok=True)

def normalize(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value)
    return re.sub(r"\s+", " ", value.casefold()).strip()

def audit(name, records):
    counts = Counter(
        text for value in records
        if (text := normalize(value))
    )
    total = sum(counts.values())
    unique = len(counts)
    duplicate_groups = sum(1 for count in counts.values() if count > 1)
    repeated = total - unique

    result = {
        "dataset": name,
        "total_nonempty_records": total,
        "unique_normalized_texts": unique,
        "duplicate_groups": duplicate_groups,
        "repeated_occurrences": repeated
    }

    print(
        f"{name}: total={total}, unique={unique}, "
        f"duplicate_groups={duplicate_groups}, "
        f"repeated_occurrences={repeated}"
    )
    return result

def parquet_records(folder, field):
    import pandas as pd
    records = []
    for path in sorted(RAW.rglob("*.parquet")):
        if folder in str(path).lower():
            frame = pd.read_parquet(path, columns=[field])
            records.extend(frame[field].dropna().tolist())
    return records

def csv_records(folder, field):
    records = []
    for path in sorted(RAW.rglob("*.csv")):
        if folder in str(path).lower():
            with path.open(
                "r", encoding="utf-8-sig", newline=""
            ) as file:
                reader = csv.DictReader(file)
                for row in reader:
                    records.append(row.get(field, ""))
    return records

def jsonl_records(folder, field):
    records = []
    for path in sorted(RAW.rglob("*.jsonl")):
        if folder in str(path).lower():
            with path.open("r", encoding="utf-8") as file:
                for line in file:
                    try:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            records.append(item.get(field, ""))
                    except json.JSONDecodeError:
                        continue
    return records

print("=" * 65)
print("WARDENAI WITHIN-DATASET DUPLICATE AUDIT")
print("=" * 65)

results = []

sources = [
    ("Deepset", lambda: parquet_records("deepset", "text")),
    ("Hinglish", lambda: parquet_records("hinglish", "text")),
    ("In-the-Wild", lambda: parquet_records("in_the_wild_jailbreak_prompts", "prompt")),
    ("Aya RedTeaming", lambda: jsonl_records("aya", "prompt")),
    ("JBB Goals", lambda: csv_records("jbb", "Goal")),
    ("MultiJail", lambda: csv_records("multijail", "en")),
    ("OR-Bench", lambda: csv_records("or-bench", "prompt")),
]

for name, loader in sources:
    try:
        results.append(audit(name, loader()))
    except Exception as error:
        print(f"ERROR - {name}: {error}")

llmail_path = FILTERED / "llmail_inject_stratified_1800.jsonl"
if llmail_path.exists():
    try:
        records = []
        with llmail_path.open("r", encoding="utf-8") as file:
            for line in file:
                item = json.loads(line)
                records.append(item.get("text", ""))
        results.append(audit("LLMail Sample", records))
    except Exception as error:
        print(f"ERROR - LLMail Sample: {error}")

report_path = REPORTS / "within_dataset_duplicate_audit.json"
with report_path.open("w", encoding="utf-8") as file:
    json.dump(results, file, indent=2, ensure_ascii=False)

print("\nREPORT:", report_path)
print("WITHIN-DATASET AUDIT COMPLETE")
