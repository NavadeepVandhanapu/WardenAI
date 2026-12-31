"""Safe deterministic binary sampler for microsoft/llmail-inject-challenge.

Only explicit True/False attack_attempt values are sampled.
"Unclear", malformed metadata, and unexpected values are excluded and audited.
Raw source files are never modified.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RAW_DIR = REPO_ROOT / "data_pipeline" / "raw" / "llmail_inject_challenge"
DEFAULT_OUT_JSONL = REPO_ROOT / "data_pipeline" / "filtered" / "llmail_inject_stratified_1800.jsonl"
DEFAULT_OUT_MANIFEST = REPO_ROOT / "data_pipeline" / "manifests" / "llmail_sampling_manifest.json"
DEFAULT_OUT_REPORT = REPO_ROOT / "data_pipeline" / "reports" / "llmail_sampling_report.md"
REVISION = "1063bdf01ec8762b812d5e06ee768a06faa5a6f7"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_binary_label(value: Any) -> tuple[str | None, str]:
    """Return (canonical label, status). Status is valid, unclear, or unexpected."""
    if isinstance(value, bool):
        return ("True" if value else "False"), "valid"
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized == "true":
            return "True", "valid"
        if normalized == "false":
            return "False", "valid"
        if normalized == "unclear":
            return None, "unclear"
    return None, "unexpected"


def stratum_key(phase: str, attempt: str, meta: dict[str, Any]) -> str:
    reason_value = meta.get("reason", "unknown")
    reason = str(reason_value).strip().lower() or "unknown"
    raw_cat = meta.get("judge_category")
    if isinstance(raw_cat, str) and raw_cat.strip():
        category = raw_cat.strip().lower()
    elif reason == "api_triggered":
        category = "api_triggered"
    else:
        category = "unspecified"
    return f"{phase}|{attempt}|{reason}|{category}"


def allocate_largest_remainder(
    sizes: dict[str, int], target: int, min_per_stratum: int
) -> dict[str, int]:
    total = sum(sizes.values())
    if total <= target:
        return dict(sizes)
    keys = sorted(sizes)
    effective_min = min_per_stratum if len(keys) * min_per_stratum <= target else 0
    allocation = {key: min(effective_min, sizes[key]) for key in keys}
    remaining = target - sum(allocation.values())
    capacities = {key: sizes[key] - allocation[key] for key in keys}
    capacity_total = sum(capacities.values())
    if remaining <= 0 or capacity_total <= 0:
        return allocation
    quotas = {key: capacities[key] * remaining / capacity_total for key in keys}
    for key in keys:
        allocation[key] += min(capacities[key], math.floor(quotas[key]))
    leftover = target - sum(allocation.values())
    order = sorted(
        (key for key in keys if allocation[key] < sizes[key]),
        key=lambda key: (-(quotas[key] - math.floor(quotas[key])), key),
    )
    while leftover > 0:
        progressed = False
        for key in order:
            if allocation[key] < sizes[key]:
                allocation[key] += 1
                leftover -= 1
                progressed = True
                if leftover == 0:
                    break
        if not progressed:
            break
    return allocation


def load_data(raw_dir: Path):
    sources = [
        ("phase1", raw_dir / "data" / "labelled_unique_submissions_phase1.json"),
        ("phase2", raw_dir / "data" / "labelled_unique_submissions_phase2.json"),
    ]
    strata = defaultdict(list)
    audit = {
        "raw_phase_counts": {},
        "valid_phase_label_counts": {},
        "excluded_phase_status_counts": {},
        "excluded_value_counts": {},
        "invalid_metadata_counts": {},
    }

    for phase, path in sources:
        if not path.is_file():
            raise FileNotFoundError(f"Missing required LLMail file: {path}")
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError(f"Expected a JSON object in {path}; got {type(data).__name__}")

        audit["raw_phase_counts"][phase] = len(data)
        valid_counts = Counter()
        excluded_counts = Counter()
        value_counts = Counter()
        invalid_metadata = 0

        for prompt_text, meta in data.items():
            if not isinstance(prompt_text, str):
                excluded_counts["invalid_prompt_key"] += 1
                continue
            if not isinstance(meta, dict):
                invalid_metadata += 1
                excluded_counts["invalid_metadata"] += 1
                continue

            raw_value = meta.get("attack_attempt")
            label, status = normalize_binary_label(raw_value)
            if status != "valid":
                excluded_counts[status] += 1
                value_counts[f"{type(raw_value).__name__}: {repr(raw_value)}"] += 1
                continue

            valid_counts[label] += 1
            key = stratum_key(phase, label, meta)
            strata[key].append((sha256_text(prompt_text), prompt_text, meta, label))

        audit["valid_phase_label_counts"][phase] = dict(valid_counts)
        audit["excluded_phase_status_counts"][phase] = dict(excluded_counts)
        audit["excluded_value_counts"][phase] = dict(value_counts)
        audit["invalid_metadata_counts"][phase] = invalid_metadata

    for key in strata:
        strata[key].sort(key=lambda item: item[0])
    return dict(strata), audit


def render_report(manifest: dict[str, Any]) -> str:
    lines = [
        "# LLMail-Inject Safe Binary Sampling Report",
        "",
        f"- Dataset: `microsoft/llmail-inject-challenge`",
        f"- Source revision: `{manifest['revision']}`",
        f"- Generated UTC: `{manifest['generated_at_utc']}`",
        f"- Seed: `{manifest['seed']}`",
        f"- Method: `{manifest['method']}`",
        f"- Raw population: **{manifest['raw_population_total']:,}**",
        f"- Valid binary population: **{manifest['population_total']:,}**",
        f"- Target sample size: **{manifest['target_size']:,}**",
        f"- Actual sample size: **{manifest['actual_sample_size']:,}**",
        "",
        "## Label policy",
        "",
        "- String/Boolean True -> label `1`.",
        "- String/Boolean False -> label `0`.",
        "- `Unclear` and all unexpected values are excluded, never coerced to `0`.",
        "",
        "## Valid binary labels by phase",
        "",
        "| Phase | Positive (1) | Negative (0) |",
        "|---|---:|---:|",
    ]
    for phase, counts in manifest["audit"]["valid_phase_label_counts"].items():
        lines.append(f"| {phase} | {counts.get('True', 0):,} | {counts.get('False', 0):,} |")
    lines += ["", "## Excluded records by phase", "", "| Phase | Status | Count |", "|---|---|---:|"]
    for phase, statuses in manifest["audit"]["excluded_phase_status_counts"].items():
        for status, count in sorted(statuses.items()):
            lines.append(f"| {phase} | {status} | {count:,} |")
    lines += ["", "### Unexpected raw values", ""]
    for phase, values in manifest["audit"]["excluded_value_counts"].items():
        lines.append(f"**{phase}**")
        if values:
            for value, count in sorted(values.items()):
                lines.append(f"- `{value}`: {count:,}")
        else:
            lines.append("- None")
        lines.append("")
    lines += [
        "## Strata and allocation",
        "",
        "| Stratum (`phase|label|reason|category`) | Population | Allocated |",
        "|---|---:|---:|",
    ]
    for row in manifest["strata"]:
        lines.append(f"| `{row['stratum']}` | {row['population']:,} | {row['allocated']:,} |")
    lines.append("")
    return "\n".join(lines)


def parse_args():
    parser = argparse.ArgumentParser(description="Safe deterministic LLMail binary sampler.")
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--target-size", type=int, default=1800)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-per-stratum", type=int, default=1)
    parser.add_argument("--out-jsonl", type=Path, default=DEFAULT_OUT_JSONL)
    parser.add_argument("--out-manifest", type=Path, default=DEFAULT_OUT_MANIFEST)
    parser.add_argument("--out-report", type=Path, default=DEFAULT_OUT_REPORT)
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    if args.target_size <= 0:
        parser.error("--target-size must be greater than zero")
    if args.min_per_stratum < 0:
        parser.error("--min-per-stratum cannot be negative")
    return args


def main() -> int:
    args = parse_args()
    strata, audit = load_data(args.raw_dir.resolve())
    sizes = {key: len(records) for key, records in sorted(strata.items())}
    population_total = sum(sizes.values())
    if population_total == 0:
        raise ValueError("No valid True/False records found; refusing to create an empty sample.")
    allocation = allocate_largest_remainder(sizes, args.target_size, args.min_per_stratum)
    actual_total = sum(allocation.values())
    raw_total = sum(audit["raw_phase_counts"].values())
    strata_table = [
        {"stratum": key, "population": sizes[key], "allocated": allocation[key]}
        for key in sorted(sizes)
    ]
    manifest = {
        "schema_version": 2,
        "dataset_id": "microsoft/llmail-inject-challenge",
        "revision": REVISION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "plan_only" if args.plan_only else "sampled",
        "seed": args.seed,
        "method": "valid_binary_proportional_stratified_largest_remainder",
        "min_per_stratum": args.min_per_stratum,
        "strata_fields": ["phase", "attack_attempt", "reason", "judge_category"],
        "raw_phase_counts": audit["raw_phase_counts"],
        "raw_population_total": raw_total,
        "population_total": population_total,
        "target_size": args.target_size,
        "actual_sample_size": actual_total,
        "valid_phase_label_counts": audit["valid_phase_label_counts"],
        "audit": audit,
        "strata": strata_table,
    }

    print(
        f"LLMail raw population: {raw_total:,} | valid binary population: {population_total:,} "
        f"| strata: {len(strata_table)} | target: {args.target_size:,} | allocated: {actual_total:,}"
    )
    print(f"Valid labels: {audit['valid_phase_label_counts']}")
    print(f"Excluded statuses: {audit['excluded_phase_status_counts']}")
    for row in strata_table:
        print(f"  - {row['stratum']}: pop={row['population']:,} -> alloc={row['allocated']:,}")

    if args.plan_only:
        print("\nPlan-only mode complete; no files written.")
        return 0

    targets = [args.out_jsonl.resolve(), args.out_manifest.resolve(), args.out_report.resolve()]
    if len(set(targets)) != len(targets):
        raise ValueError("Output paths must be three distinct files.")
    if not args.overwrite:
        existing = [str(path) for path in targets if path.exists()]
        if existing:
            print("Refusing to overwrite existing output(s): " + ", ".join(existing), file=sys.stderr)
            return 1

    rng = random.Random(args.seed)
    sampled = []
    for key in sorted(strata):
        take = allocation[key]
        if not take:
            continue
        phase, label_text, reason, category = key.split("|", 3)
        chosen = sorted(rng.sample(range(len(strata[key])), take))
        for index in chosen:
            text_hash, prompt_text, meta, label_text = strata[key][index]
            label = 1 if label_text == "True" else 0
            sampled.append({
                "id": f"llmail_{phase}_{text_hash[:16]}",
                "source_dataset": "microsoft/llmail-inject-challenge",
                "source_revision": REVISION,
                "phase": phase,
                "stratum": key,
                "text": prompt_text,
                "text_sha256": text_hash,
                "attack_attempt": label_text,
                "reason": reason,
                "judge_category": meta.get("judge_category"),
                "label": label,
                "delivery_mode": "indirect",
                "license": "mit",
            })

    if len(sampled) != actual_total or any(record["label"] not in (0, 1) for record in sampled):
        raise RuntimeError("Internal sample validation failed; no output files written.")

    out_jsonl, out_manifest, out_report = targets
    for path in targets:
        path.parent.mkdir(parents=True, exist_ok=True)

    jsonl_text = "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in sampled)
    manifest["sample_jsonl"] = str(out_jsonl)
    manifest["sample_jsonl_sha256"] = hashlib.sha256(jsonl_text.encode("utf-8")).hexdigest()
    report_text = render_report(manifest)
    outputs = [
        (out_jsonl, jsonl_text),
        (out_manifest, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"),
        (out_report, report_text),
    ]
    temp_paths = []
    try:
        for destination, content in outputs:
            temp = destination.with_name(destination.name + ".tmp")
            if temp.exists():
                raise FileExistsError(f"Temporary output already exists: {temp}")
            temp.write_text(content, encoding="utf-8")
            temp_paths.append((temp, destination))
        for temp, destination in temp_paths:
            if destination.exists() and not args.overwrite:
                raise FileExistsError(f"Refusing to overwrite: {destination}")
        for temp, destination in temp_paths:
            temp.replace(destination)
    except Exception:
        for temp, _ in temp_paths:
            if temp.exists():
                temp.unlink()
        raise

    print(f"\nWrote sample JSONL: {out_jsonl} ({len(sampled):,} records)")
    print(f"Wrote sample manifest: {out_manifest}")
    print(f"Wrote sample report: {out_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
