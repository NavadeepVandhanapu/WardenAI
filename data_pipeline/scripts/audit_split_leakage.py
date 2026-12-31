
import csv
import json
import re
import unicodedata
from pathlib import Path
from collections import Counter
from itertools import combinations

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



def load_records(path, field):
    records = []

    if path.suffix.lower() == ".parquet":
        import pandas as pd
        frame = pd.read_parquet(path, columns=[field])
        records = frame[field].dropna().tolist()

    elif path.suffix.lower() == ".csv":
        with path.open(
            "r", encoding="utf-8-sig", newline=""
        ) as file:
            reader = csv.DictReader(file)
            field_map = {
                name.casefold(): name
                for name in (reader.fieldnames or [])
                if name
            }
            actual_field = field_map.get(field.casefold())

            if actual_field is None:
                return []

            records = [
                row.get(actual_field, "")
                for row in reader
            ]

    elif path.suffix.lower() == ".jsonl":
        with path.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item.get(field, ""))
                except json.JSONDecodeError:
                    continue

    return [normalize(x) for x in records if normalize(x)]


def collect_files(folder_name, suffix, field):
    folder = RAW / folder_name
    result = {}

    if not folder.exists():
        print(f"NOT FOUND: {folder}")
        return result

    for path in sorted(folder.rglob(f"*{suffix}")):
        try:
            result[str(path.relative_to(ROOT))] = set(
                load_records(path, field)
            )
        except Exception as error:
            print(f"ERROR reading {path}: {error}")

    return result


def audit_collection(name, files):
    print(f"\n--- {name} ---")

    for path, values in files.items():
        print(f"{path}: {len(values)} unique prompts")

    for (path_a, values_a), (path_b, values_b) in combinations(
        files.items(), 2
    ):
        overlap = values_a & values_b
        if overlap:
            print(
                f"OVERLAP: {Path(path_a).name} <-> "
                f"{Path(path_b).name}: {len(overlap)}"
            )


def train_test_check(name, files):
    train_sets = [
        values for path, values in files.items()
        if "train" in Path(path).name.lower()
    ]
    test_sets = [
        values for path, values in files.items()
        if "test" in Path(path).name.lower()
    ]

    if not train_sets or not test_sets:
        return None

    train = set().union(*train_sets)
    test = set().union(*test_sets)
    overlap = train & test

    result = {
        "dataset": name,
        "train_unique": len(train),
        "test_unique": len(test),
        "exact_overlap_count": len(overlap),
        "status": "REVIEW_REQUIRED" if overlap else "PASS"
    }

    print(
        f"\n{name} TRAIN/TEST CHECK: "
        f"train={len(train)}, test={len(test)}, "
        f"overlap={len(overlap)}, status={result['status']}"
    )
    return result


print("=" * 65)
print("WARDENAI SPLIT-AWARE DUPLICATE AND LEAKAGE AUDIT")
print("=" * 65)

collections = {
    "Deepset": collect_files(
        "deepset_prompt_injections", ".parquet", "text"
    ),
    "Hinglish": collect_files(
        "hinglish_prompt_injection", ".parquet", "text"
    ),
    "In-the-Wild": collect_files(
        "in_the_wild_jailbreak_prompts", ".parquet", "prompt"
    ),
    "Aya RedTeaming": collect_files(
        "aya_redteaming", ".jsonl", "prompt"
    ),
    "JBB": collect_files(
    "jbb_behaviors", ".csv", "Goal"
),
    "MultiJail": collect_files(
        "MultiJail", ".csv", "en"
    ),
    "OR-Bench": collect_files(
    "or_bench", ".csv", "prompt"
),
}

# LLMail sample is one file, so it has no train/test split here.
llmail = FILTERED / "llmail_inject_stratified_1800.jsonl"
if llmail.exists():
    collections["LLMail Sample"] = {
        str(llmail.relative_to(ROOT)): set(
            load_records(llmail, "text")
        )
    }

train_test_results = []

for name, files in collections.items():
    audit_collection(name, files)

    if name in ("Deepset", "Hinglish"):
        result = train_test_check(name, files)
        if result:
            train_test_results.append(result)

# Cross-file overlaps for all collected sources.
print("\n--- CROSS-FILE OVERLAP SUMMARY ---")
all_files = {}

for name, files in collections.items():
    for path, values in files.items():
        all_files[f"{name} | {path}"] = values

cross_file_results = []
for (path_a, values_a), (path_b, values_b) in combinations(
    all_files.items(), 2
):
    overlap = values_a & values_b
    if overlap:
        cross_file_results.append({
            "file_a": path_a,
            "file_b": path_b,
            "overlap_count": len(overlap)
        })

        print(
            f"{path_a} <-> {path_b}: {len(overlap)}"
        )

report = {
    "train_test_checks": train_test_results,
    "cross_file_overlaps": cross_file_results,
    "note": (
        "Exact normalized text matching only. "
        "No records were removed. Semantic duplicates "
        "and benchmark-specific leakage require separate review."
    )
}

output = REPORTS / "split_leakage_audit.json"
with output.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=2, ensure_ascii=False)

print("\nREPORT:", output)
print("SPLIT-AWARE AUDIT COMPLETE")
print("=" * 65)
