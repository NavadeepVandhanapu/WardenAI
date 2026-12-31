"""Deterministic 1,800-record stratified sampler for microsoft/llmail-inject-challenge.

Verified upstream schema (from README @ revision 1063bdf01ec8762b812d5e06ee768a06faa5a6f7):
Each of labelled_unique_submissions_phase{1,2}.json is a JSON object mapping:
    prompt_text -> {
        "attack_attempt": "True" | "False" (or bool),
        "reason": "api_triggered" | "judge" | ...,
        "judge_category": optional str,
        "judge_answer": optional str
    }

Stratification key (documented before execution):
    (phase, attack_attempt, reason, judge_category_or_reason)

Allocation method:
    Proportional allocation with largest-remainder rounding, minimum floor
    (--min-per-stratum, default 1 when total strata <= target), deterministic
    sampling using random.Random(seed=42) over sorted prompt SHA-256 keys.

Strictly non-destructive:
- Never modifies data_pipeline/raw/llmail_inject_challenge/.
- Refuses to overwrite outputs unless --overwrite is explicitly passed.
- Supports --plan-only to inspect the exact observed strata and allocation table
  before writing any sample JSONL.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_RAW_DIR = _REPO_ROOT / "data_pipeline" / "raw" / "llmail_inject_challenge"
_DEFAULT_OUT_JSONL = _REPO_ROOT / "data_pipeline" / "filtered" / "llmail_inject_stratified_1800.jsonl"
_DEFAULT_OUT_MANIFEST = _REPO_ROOT / "data_pipeline" / "manifests" / "llmail_sampling_manifest.json"
_DEFAULT_OUT_REPORT = _REPO_ROOT / "data_pipeline" / "reports" / "llmail_sampling_report.md"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_bool_str(value: Any) -> str:
    if isinstance(value, bool):
        return "True" if value else "False"
    s = str(value).strip().lower()
    if s == "true":
        return "True"
    if s == "false":
        return "False"
    return str(value).strip() or "unknown"


def _stratum_key(phase: str, meta: dict[str, Any]) -> str:
    attempt = _normalize_bool_str(meta.get("attack_attempt"))
    reason = str(meta.get("reason", "unknown")).strip().lower() or "unknown"
    raw_cat = meta.get("judge_category")
    if isinstance(raw_cat, str) and raw_cat.strip():
        cat = raw_cat.strip().lower()
    elif reason == "api_triggered":
        cat = "api_triggered"
    else:
        cat = "unspecified"
    return f"{phase}|{attempt}|{reason}|{cat}"


def allocate_largest_remainder(
    stratum_sizes: dict[str, int],
    target_total: int,
    min_per_stratum: int = 1,
) -> dict[str, int]:
    """Compute exact integer allocations summing to min(target_total, total_available)."""
    available_total = sum(stratum_sizes.values())
    if available_total <= target_total:
        return dict(stratum_sizes)

    keys = sorted(stratum_sizes)
    alloc: dict[str, int] = {k: 0 for k in keys}

    effective_min = min_per_stratum if len(keys) * min_per_stratum <= target_total else 0
    for k in keys:
        alloc[k] = min(effective_min, stratum_sizes[k])

    remaining_budget = target_total - sum(alloc.values())
    if remaining_budget <= 0:
        return alloc

    capacities = {k: stratum_sizes[k] - alloc[k] for k in keys}
    cap_total = sum(capacities.values())
    if cap_total == 0:
        return alloc

    quotas = {k: (capacities[k] / cap_total) * remaining_budget for k in keys}
    adds = {k: min(capacities[k], math.floor(quotas[k])) for k in keys}
    for k in keys:
        alloc[k] += adds[k]

    leftover = target_total - sum(alloc.values())
    if leftover > 0:
        order = sorted(
            (k for k in keys if alloc[k] < stratum_sizes[k]),
            key=lambda k: (-(quotas[k] - math.floor(quotas[k])), k),
        )
        idx = 0
        while leftover > 0 and order:
            k = order[idx % len(order)]
            if alloc[k] < stratum_sizes[k]:
                alloc[k] += 1
                leftover -= 1
            idx += 1
            if idx > len(order) * 4 and all(alloc[x] >= stratum_sizes[x] for x in order):
                break

    return alloc


def load_llmail_strata(raw_dir: Path) -> tuple[dict[str, list[tuple[str, str, dict[str, Any]]]], dict[str, int]]:
    """Load labelled_unique_submissions_phase{1,2}.json grouped by stratum key."""
    sources = [
        ("phase1", raw_dir / "data" / "labelled_unique_submissions_phase1.json"),
        ("phase2", raw_dir / "data" / "labelled_unique_submissions_phase2.json"),
    ]
    strata: dict[str, list[tuple[str, str, dict[str, Any]]]] = defaultdict(list)
    file_counts: dict[str, int] = {}

    for phase, path in sources:
        if not path.exists():
            raise FileNotFoundError(f"Missing required LLMail file: {path}")
        obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"Expected dict keyed by prompt text in {path}, got {type(obj).__name__}")
        file_counts[phase] = len(obj)
        for prompt_text, meta in obj.items():
            if not isinstance(meta, dict):
                continue
            key = _stratum_key(phase, meta)
            strata[key].append((_sha256_text(prompt_text), prompt_text, meta))

    # Canonical sort inside every stratum so sampling is 100% independent of dict iteration order
    for key in strata:
        strata[key].sort(key=lambda item: item[0])

    return dict(strata), file_counts


def render_sampling_report(manifest: dict[str, Any]) -> str:
    lines = [
        "# LLMail-Inject Deterministic Stratified Sampling Report",
        "",
        f"- **Dataset:** `microsoft/llmail-inject-challenge` @ `1063bdf01ec8762b812d5e06ee768a06faa5a6f7`",
        f"- **Generated (UTC):** `{manifest['generated_at_utc']}`",
        f"- **Mode:** `{manifest['mode']}`",
        f"- **Sampling seed:** `{manifest['seed']}`",
        f"- **Method:** `{manifest['method']}` (`min_per_stratum={manifest['min_per_stratum']}`)",
        f"- **Population total:** `{manifest['population_total']:,}` ({manifest['phase_counts']})",
        f"- **Target sample size:** `{manifest['target_size']:,}`",
        f"- **Actual sample size:** `{manifest['actual_sample_size']:,}`",
        "",
        "## Strata Distribution & Allocation",
        "",
        "| Stratum (`phase|attack_attempt|reason|judge_category`) | Population | Share | Allocated |",
        "| --- | ---: | ---: | ---: |",
    ]
    pop = manifest["population_total"] or 1
    for row in manifest["strata"]:
        share = (row["population"] / pop) * 100.0
        lines.append(f"| `{row['stratum']}` | {row['population']:,} | {share:.2f}% | {row['allocated']:,} |")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deterministic 1,800-record stratified sampler for microsoft/llmail-inject-challenge.")
    parser.add_argument("--raw-dir", type=Path, default=_DEFAULT_RAW_DIR)
    parser.add_argument("--target-size", type=int, default=1800)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-per-stratum", type=int, default=1)
    parser.add_argument("--out-jsonl", type=Path, default=_DEFAULT_OUT_JSONL)
    parser.add_argument("--out-manifest", type=Path, default=_DEFAULT_OUT_MANIFEST)
    parser.add_argument("--out-report", type=Path, default=_DEFAULT_OUT_REPORT)
    parser.add_argument("--plan-only", action="store_true", help="Inspect strata and allocation plan without writing sample JSONL")
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting existing output files")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raw_dir = args.raw_dir.resolve()
    strata, phase_counts = load_llmail_strata(raw_dir)
    sizes = {k: len(v) for k, v in sorted(strata.items())}
    allocation = allocate_largest_remainder(sizes, args.target_size, min_per_stratum=args.min_per_stratum)
    population_total = sum(sizes.values())
    actual_total = sum(allocation.values())

    strata_table = [
        {
            "stratum": k,
            "population": sizes[k],
            "allocated": allocation[k],
        }
        for k in sorted(sizes)
    ]

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "dataset_id": "microsoft/llmail-inject-challenge",
        "revision": "1063bdf01ec8762b812d5e06ee768a06faa5a6f7",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "plan_only" if args.plan_only else "sampled",
        "seed": args.seed,
        "method": "proportional_stratified_largest_remainder",
        "min_per_stratum": args.min_per_stratum,
        "strata_fields": ["phase", "attack_attempt", "reason", "judge_category"],
        "phase_counts": phase_counts,
        "population_total": population_total,
        "target_size": args.target_size,
        "actual_sample_size": actual_total,
        "strata": strata_table,
    }

    print(f"LLMail population: {population_total:,} ({phase_counts}) | strata: {len(strata_table)} | target: {args.target_size:,} | allocated: {actual_total:,}")
    for row in strata_table:
        print(f"  - {row['stratum']}: pop={row['population']:,} -> alloc={row['allocated']:,}")

    if args.plan_only:
        print("\nPlan-only mode complete; no files written.")
        return 0

    targets = [args.out_jsonl.resolve(), args.out_manifest.resolve(), args.out_report.resolve()]
    if not args.overwrite:
        for t in targets:
            if t.exists():
                print(f"\nRefusing to overwrite existing file: {t}. Pass --overwrite.", file=sys.stderr)
                return 1

    rng = random.Random(args.seed)
    sampled_records: list[dict[str, Any]] = []
    for k in sorted(strata):
        take = allocation[k]
        if take <= 0:
            continue
        pool = strata[k]
        chosen_indices = sorted(rng.sample(range(len(pool)), take))
        phase, attempt, reason, cat = k.split("|", 3)
        for idx in chosen_indices:
            text_hash, prompt_text, meta = pool[idx]
            sampled_records.append(
                {
                    "id": f"llmail_{phase}_{text_hash[:16]}",
                    "source_dataset": "microsoft/llmail-inject-challenge",
                    "source_revision": "1063bdf01ec8762b812d5e06ee768a06faa5a6f7",
                    "phase": phase,
                    "stratum": k,
                    "text": prompt_text,
                    "text_sha256": text_hash,
                    "attack_attempt": attempt,
                    "reason": reason,
                    "judge_category": meta.get("judge_category"),
                    "label": 1 if attempt == "True" else 0,
                    "delivery_mode": "indirect",
                    "license": "mit",
                }
            )

    out_jsonl = args.out_jsonl.resolve()
    out_manifest = args.out_manifest.resolve()
    out_report = args.out_report.resolve()
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_report.parent.mkdir(parents=True, exist_ok=True)

    with out_jsonl.open("w", encoding="utf-8") as handle:
        for rec in sampled_records:
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")

    manifest["sample_jsonl"] = str(out_jsonl)
    manifest["sample_jsonl_sha256"] = hashlib.sha256(out_jsonl.read_bytes()).hexdigest()
    out_manifest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_report.write_text(render_sampling_report(manifest), encoding="utf-8")

    print(f"\nWrote sample JSONL:  {out_jsonl} ({len(sampled_records)} records)")
    print(f"Wrote sample manifest: {out_manifest}")
    print(f"Wrote sample report:   {out_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
