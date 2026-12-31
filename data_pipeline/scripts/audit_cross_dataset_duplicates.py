
import csv
import json
import re
import unicodedata
from pathlib import Path
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data_pipeline" / "raw"
FILTERED = ROOT / "data_pipeline" / "filtered"

def normalize(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value)
    return re.sub(r"\s+", " ", value.casefold()).strip()

datasets = {}

def add(dataset, value):
    value = normalize(value)
    if value:
        datasets[dataset].add(value)

def read_jsonl(path, dataset, field):
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    add(dataset, record.get(field, ""))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

def read_csv_column(path, dataset, field):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if field not in (reader.fieldnames or []):
            return
        for row in reader:
            add(dataset, row.get(field, ""))

def read_parquet(path, dataset, field):
    import pandas as pd
    frame = pd.read_parquet(path, columns=[field])
    for value in frame[field].dropna():
        add(dataset, value)

def find_files(folder, suffix):
    if not folder.exists():
        return []
    return sorted(p for p in folder.rglob("*") if p.is_file()
                  and p.suffix.lower() == suffix)

def run_parquets(dataset, folder, field):
    files = find_files(RAW, ".parquet")
    matched = [p for p in files if folder in str(p).lower()]
    for path in matched:
        try:
            read_parquet(path, dataset, field)
        except Exception as e:
            print(f"Could not read {path}: {e}")
    if not matched:
        print(f"NOT FOUND: {dataset} parquet files")

def run_csvs(dataset, folder, field):
    files = find_files(RAW, ".csv")
    matched = [p for p in files if folder in str(p).lower()]
    for path in matched:
        try:
            read_csv_column(path, dataset, field)
        except Exception as e:
            print(f"Could not read {path}: {e}")
    if not matched:
        print(f"NOT FOUND: {dataset} CSV files")

def run_jsonls(dataset, folder, field):
    files = find_files(RAW, ".jsonl")
    matched = [p for p in files if folder in str(p).lower()]
    for path in matched:
        try:
            read_jsonl(path, dataset, field)
        except Exception as e:
            print(f"Could not read {path}: {e}")
    if not matched:
        print(f"NOT FOUND: {dataset} JSONL files")

print("=" * 65)
print("WARDENAI CROSS-DATASET EXACT DUPLICATE AUDIT")
print("=" * 65)

for name in [
    "Deepset", "Hinglish", "In-the-Wild", "Aya RedTeaming",
    "JBB Goals", "LLMail Sample", "MultiJail", "OR-Bench"
]:    datasets[name] = set()

run_parquets("Deepset", "deepset", "text")
run_parquets("Hinglish", "hinglish", "text")
run_parquets("In-the-Wild", "in_the_wild_jailbreak_prompts", "prompt")
run_jsonls("Aya RedTeaming", "aya", "prompt")
run_csvs("JBB Goals", "jbb", "Goal")
run_csvs("MultiJail", "multijail", "en")
run_csvs("OR-Bench", "or-bench", "prompt")

llmail = FILTERED / "llmail_inject_stratified_1800.jsonl"
if llmail.exists():
    read_jsonl(llmail, "LLMail Sample", "text")
else:
    print("NOT FOUND: LLMail sample JSONL")

print("\nUNIQUE NORMALIZED TEXT COUNTS")
for name, values in datasets.items():
    print(f"{name}: {len(values)}")

print("\nPAIRWISE EXACT OVERLAPS")
names = list(datasets)
total_pairs = 0

for i in range(len(names)):
    for j in range(i + 1, len(names)):
        common = datasets[names[i]] & datasets[names[j]]
        if common:
            print(f"{names[i]} <-> {names[j]}: {len(common)}")
            total_pairs += len(common)

print("\n" + "=" * 65)
print(f"TOTAL PAIRWISE OVERLAP COUNT: {total_pairs}")
print("AUDIT COMPLETE")
print("=" * 65)
