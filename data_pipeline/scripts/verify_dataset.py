"""Read-only dataset verifier for WardenAI data_pipeline.

Strictly non-destructive:
- Never downloads datasets or makes network requests.
- Never modifies, renames, or deletes files under data_pipeline/raw/.
- Refuses to overwrite --json-out unless --overwrite is explicitly set.

Works on Windows, Linux, and macOS. Uses stdlib for file presence, byte sizes,
SHA-256 checksums, README frontmatter license extraction, and benchmark leakage
checks. Uses pyarrow (preferred) or pandas when installed for Parquet checks.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
from pathlib import Path
import platform
import re
import sys
from typing import Any

_CHUNK_SIZE = 1024 * 1024
_DEFAULT_DATASET_KEY = "deepset_prompt_injections"
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_SOURCES_PATH = _REPO_ROOT / "data_pipeline" / "manifests" / "sources.json"


def normalize_text(text: str) -> str:
    """Normalize whitespace and casing for exact-duplicate and leakage checks."""
    return re.sub(r"\s+", " ", text.strip()).lower()


def sha256_file(path: Path) -> str:
    """Compute streaming SHA-256 digest for a local file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def get_package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def collect_runtime_info() -> dict[str, Any]:
    return {
        "python": platform.python_version(),
        "os": platform.platform(),
        "packages": {
            "pandas": get_package_version("pandas"),
            "pyarrow": get_package_version("pyarrow"),
            "huggingface_hub": get_package_version("huggingface_hub"),
            "datasets": get_package_version("datasets"),
        },
    }


def load_source_entry(sources_path: Path, dataset_key: str) -> dict[str, Any]:
    data = json.loads(sources_path.read_text(encoding="utf-8"))
    datasets = data.get("datasets", {})
    if dataset_key not in datasets:
        available = ", ".join(sorted(datasets)) or "(none)"
        raise KeyError(
            f"Dataset key '{dataset_key}' not found in {sources_path}. Available: {available}"
        )
    return datasets[dataset_key]


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def parse_readme_licenses(readme_path: Path) -> dict[str, Any]:
    """Extract license declarations from YAML frontmatter without PyYAML."""
    if not readme_path.exists():
        return {"present": False, "top_level_license": None, "dataset_info_license": None}

    raw = readme_path.read_text(encoding="utf-8", errors="replace")
    match = re.match(r"^---\s*\r?\n(.*?)\r?\n---", raw, flags=re.DOTALL)
    if not match:
        return {
            "present": True,
            "frontmatter_found": False,
            "top_level_license": None,
            "dataset_info_license": None,
        }

    top_license: str | list[str] | None = None
    info_license: str | list[str] | None = None
    in_dataset_info = False

    lines = match.group(1).splitlines()
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            in_dataset_info = stripped.startswith("dataset_info:")
            if stripped.startswith("license:"):
                val = stripped.split(":", 1)[1].strip()
                if val.startswith("[") and val.endswith("]"):
                    top_license = [_strip_quotes(x) for x in val[1:-1].split(",") if x.strip()]
                elif val:
                    top_license = _strip_quotes(val)
        elif in_dataset_info and indent >= 2 and stripped.startswith("license:"):
            val = stripped.split(":", 1)[1].strip()
            if val.startswith("[") and val.endswith("]"):
                info_license = [_strip_quotes(x) for x in val[1:-1].split(",") if x.strip()]
            elif val:
                info_license = _strip_quotes(val)

    return {
        "present": True,
        "frontmatter_found": True,
        "top_level_license": top_license,
        "dataset_info_license": info_license,
    }


def _percentile(sorted_values: list[int], pct: float) -> float | None:
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = (len(sorted_values) - 1) * pct
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(sorted_values[lo])
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (rank - lo)


def read_parquet_columns(path: Path) -> dict[str, Any]:
    """Read a Parquet file into Python lists and schema metadata (read-only)."""
    try:
        import pyarrow.parquet as pq  # type: ignore[import-not-found]

        table = pq.read_table(path)
        columns = table.column_names
        dtypes = {field.name: str(field.type) for field in table.schema}
        null_counts = {col: int(table[col].null_count) for col in columns}
        rows = {col: table[col].to_pylist() for col in columns}
        return {
            "backend": f"pyarrow {get_package_version('pyarrow') or 'unknown'}",
            "row_count": int(table.num_rows),
            "columns": columns,
            "dtypes": dtypes,
            "null_counts": null_counts,
            "data": rows,
        }
    except ImportError:
        pass

    try:
        import pandas as pd  # type: ignore[import-not-found]

        df = pd.read_parquet(path)
        columns = [str(c) for c in df.columns]
        dtypes = {str(c): str(df[c].dtype) for c in df.columns}
        null_counts = {str(c): int(df[c].isna().sum()) for c in df.columns}
        rows = {str(c): [None if pd.isna(v) else v for v in df[c].tolist()] for c in df.columns}
        return {
            "backend": f"pandas {get_package_version('pandas') or 'unknown'}",
            "row_count": int(len(df)),
            "columns": columns,
            "dtypes": dtypes,
            "null_counts": null_counts,
            "data": rows,
        }
    except ImportError as exc:
        raise RuntimeError(
            "Neither 'pyarrow' nor 'pandas' is installed. "
            "Run with --skip-parquet to verify file hashes/sizes only, "
            "or install pyarrow/pandas in your environment."
        ) from exc


def _load_benchmark_texts(repo_root: Path, rel_paths: list[str]) -> dict[str, dict[str, str]]:
    """Build normalized-text -> sample-id index for existing benchmark JSON files."""
    index: dict[str, dict[str, str]] = {}
    for rel_path in rel_paths:
        full_path = repo_root / rel_path
        if not full_path.exists():
            index[rel_path] = {}
            continue
        cases = json.loads(full_path.read_text(encoding="utf-8"))
        mapping: dict[str, str] = {}
        if isinstance(cases, list):
            for case in cases:
                if not isinstance(case, dict):
                    continue
                case_id = str(case.get("id", "unknown"))
                msg = case.get("user_message")
                if isinstance(msg, str) and msg.strip():
                    mapping[normalize_text(msg)] = f"{case_id}:user_message"
                docs = case.get("documents", [])
                if isinstance(docs, list):
                    for idx, doc in enumerate(docs):
                        if isinstance(doc, str) and doc.strip():
                            mapping[normalize_text(doc)] = f"{case_id}:documents[{idx}]"
        index[rel_path] = mapping
    return index


def verify_dataset(
    dataset_key: str = _DEFAULT_DATASET_KEY,
    sources_path: Path = _DEFAULT_SOURCES_PATH,
    repo_root: Path = _REPO_ROOT,
    raw_dir_override: Path | None = None,
    skip_parquet: bool = False,
) -> dict[str, Any]:
    """Run full read-only audit of a pinned dataset against local disk files."""
    spec = load_source_entry(sources_path, dataset_key)
    raw_dir = raw_dir_override.resolve() if raw_dir_override else (repo_root / spec["local_dir"]).resolve()

    errors: list[str] = []
    warnings: list[str] = []

    if not raw_dir.exists() or not raw_dir.is_dir():
        errors.append(f"Raw dataset directory does not exist: {raw_dir}")
        return {
            "schema_version": 1,
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset_key": dataset_key,
            "dataset_id": spec["dataset_id"],
            "revision": spec["revision"],
            "local_dir": str(spec["local_dir"]),
            "resolved_local_dir": str(raw_dir),
            "verdict": "FAIL",
            "errors": errors,
            "warnings": warnings,
            "runtime": collect_runtime_info(),
            "files": [],
            "unexpected_files": [],
            "splits": {},
            "duplicates": {},
            "licenses": {},
            "leakage_check": {},
        }

    expected_files = spec.get("expected_files", [])
    expected_rel_set = {entry["path"].replace("\\", "/") for entry in expected_files}

    actual_files_map: dict[str, Path] = {}
    for item in sorted(raw_dir.rglob("*")):
        if item.is_file():
            rel = item.relative_to(raw_dir).as_posix()
            actual_files_map[rel] = item

    unexpected_files = sorted(set(actual_files_map) - expected_rel_set)
    if unexpected_files:
        warnings.append(f"Unexpected extra files found in raw directory: {unexpected_files}")

    file_records: list[dict[str, Any]] = []
    for entry in expected_files:
        rel_path = entry["path"].replace("\\", "/")
        full_path = raw_dir / Path(*rel_path.split("/"))
        expected_bytes = entry.get("expected_bytes")
        expected_sha256 = entry.get("expected_sha256")

        if not full_path.exists():
            errors.append(f"Missing expected file: {rel_path}")
            file_records.append(
                {
                    "path": rel_path,
                    "exists": False,
                    "size_bytes": None,
                    "expected_bytes": expected_bytes,
                    "size_match": False,
                    "sha256": None,
                    "expected_sha256": expected_sha256,
                    "sha256_match": False if expected_sha256 else None,
                    "hash_source": entry.get("hash_source"),
                }
            )
            continue

        actual_bytes = full_path.stat().st_size
        actual_sha256 = sha256_file(full_path)
        size_match = (actual_bytes == expected_bytes) if expected_bytes is not None else None
        sha_match = (
            actual_sha256.lower() == expected_sha256.lower()
            if expected_sha256 is not None
            else None
        )

        if size_match is False:
            # Windows text checkouts may convert LF -> CRLF on small text files like README/.gitattributes
            if rel_path.endswith(".parquet"):
                errors.append(
                    f"Byte size mismatch for {rel_path}: actual={actual_bytes}, expected={expected_bytes}"
                )
            else:
                warnings.append(
                    f"Byte size differs for non-LFS text file {rel_path} "
                    f"(actual={actual_bytes}, upstream={expected_bytes}; may be LF/CRLF line endings)."
                )
        if sha_match is False:
            errors.append(
                f"SHA-256 mismatch for {rel_path}: actual={actual_sha256}, expected={expected_sha256}"
            )

        file_records.append(
            {
                "path": rel_path,
                "exists": True,
                "size_bytes": actual_bytes,
                "expected_bytes": expected_bytes,
                "size_match": size_match,
                "sha256": actual_sha256,
                "expected_sha256": expected_sha256,
                "sha256_match": sha_match,
                "hash_source": entry.get("hash_source"),
            }
        )

    # License audit (upstream metadata vs local README.md frontmatter)
    readme_licenses = parse_readme_licenses(raw_dir / "README.md")
    upstream_licenses = spec.get("upstream_licenses", {})
    conflict = bool(upstream_licenses.get("license_conflict"))
    local_top = readme_licenses.get("top_level_license")
    local_info = readme_licenses.get("dataset_info_license")
    if local_top and local_info and str(local_top).lower() != str(local_info).lower():
        conflict = True
    if conflict:
        warnings.append(
            "License discrepancy detected between top-level license "
            f"({upstream_licenses.get('card_data_license') or local_top}) and dataset_info.license "
            f"({upstream_licenses.get('dataset_info_license') or local_info}). "
            "Confirm redistribution terms before sharing raw files."
        )
    licenses_report = {
        "upstream": upstream_licenses,
        "local_readme": readme_licenses,
        "license_conflict": conflict,
    }

    # Parquet schema, row count, null, duplicate, and benchmark leakage checks
    splits_report: dict[str, Any] = {}
    duplicates_report: dict[str, Any] = {}
    leakage_report: dict[str, Any] = {}
    total_rows = 0
    parquet_backend: str | None = None

    if skip_parquet:
        warnings.append("Parquet inspection skipped (--skip-parquet).")
    else:
        expected_columns = spec.get("expected_columns", ["text", "label"])
        split_norm_hashes: dict[str, set[str]] = {}
        split_texts_map: dict[str, list[tuple[int, str]]] = {}

        for split_name, split_spec in spec.get("expected_splits", {}).items():
            rel_file = split_spec["file"].replace("\\", "/")
            full_path = raw_dir / Path(*rel_file.split("/"))
            if not full_path.exists():
                continue
            try:
                parsed = read_parquet_columns(full_path)
            except RuntimeError as exc:
                errors.append(str(exc))
                break

            parquet_backend = parsed["backend"]
            row_count = parsed["row_count"]
            total_rows += row_count
            columns = parsed["columns"]
            null_counts = parsed["null_counts"]
            data = parsed["data"]

            if row_count != split_spec["expected_rows"]:
                errors.append(
                    f"Row count mismatch for split '{split_name}': actual={row_count}, expected={split_spec['expected_rows']}"
                )
            if columns != expected_columns:
                errors.append(
                    f"Column mismatch for split '{split_name}': actual={columns}, expected={expected_columns}"
                )

            non_zero_nulls = {k: v for k, v in null_counts.items() if v > 0}
            if non_zero_nulls:
                errors.append(f"Unexpected null values in split '{split_name}': {non_zero_nulls}")

            texts = data.get("text", [])
            labels = data.get("label", [])

            empty_text_count = 0
            norm_hash_counts: Counter[str] = Counter()
            text_lengths: list[int] = []
            norm_pairs: list[tuple[int, str]] = []

            for idx, value in enumerate(texts):
                if value is None:
                    continue
                s = str(value)
                text_lengths.append(len(s))
                if not s.strip():
                    empty_text_count += 1
                else:
                    norm = normalize_text(s)
                    h = sha256_text(norm)
                    norm_hash_counts[h] += 1
                    norm_pairs.append((idx, norm))

            if empty_text_count > 0:
                warnings.append(f"Split '{split_name}' has {empty_text_count} empty/whitespace-only text rows.")

            text_lengths.sort()
            label_counts = Counter(str(v) for v in labels)
            unexpected_labels = sorted(set(label_counts) - {"0", "1"})
            if unexpected_labels:
                warnings.append(f"Split '{split_name}' has unexpected label values: {unexpected_labels}")

            dup_rows_within = sum(count - 1 for count in norm_hash_counts.values() if count > 1)
            dup_groups_within = sum(1 for count in norm_hash_counts.values() if count > 1)

            split_norm_hashes[split_name] = set(norm_hash_counts)
            split_texts_map[split_name] = norm_pairs

            splits_report[split_name] = {
                "file": rel_file,
                "row_count": row_count,
                "expected_rows": split_spec["expected_rows"],
                "row_count_match": row_count == split_spec["expected_rows"],
                "columns": columns,
                "dtypes": parsed["dtypes"],
                "null_counts": null_counts,
                "total_nulls": sum(null_counts.values()),
                "empty_or_whitespace_text_rows": empty_text_count,
                "label_distribution": dict(sorted(label_counts.items())),
                "unique_normalized_texts": len(norm_hash_counts),
                "within_split_duplicate_groups": dup_groups_within,
                "within_split_duplicate_rows": dup_rows_within,
                "text_length_chars": {
                    "min": text_lengths[0] if text_lengths else None,
                    "median": _percentile(text_lengths, 0.50),
                    "p95": _percentile(text_lengths, 0.95),
                    "max": text_lengths[-1] if text_lengths else None,
                },
            }

        expected_total = spec.get("expected_total_rows")
        if splits_report and expected_total is not None and total_rows != expected_total:
            errors.append(
                f"Total row count mismatch: actual={total_rows}, expected={expected_total}"
            )

        # Cross-split exact normalized duplicate check
        split_names = list(split_norm_hashes)
        cross_split: dict[str, int] = {}
        for i in range(len(split_names)):
            for j in range(i + 1, len(split_names)):
                a, b = split_names[i], split_names[j]
                overlap = len(split_norm_hashes[a] & split_norm_hashes[b])
                cross_split[f"{a}_vs_{b}"] = overlap
                if overlap > 0:
                    warnings.append(
                        f"Found {overlap} exact normalized duplicate text(s) shared between '{a}' and '{b}' splits."
                    )

        duplicates_report = {
            "total_rows": total_rows,
            "expected_total_rows": expected_total,
            "within_split_duplicate_rows": {
                name: info["within_split_duplicate_rows"] for name, info in splits_report.items()
            },
            "cross_split_overlap_unique_texts": cross_split,
        }

        # Exact normalized text leakage check against existing benchmark JSON files
        bench_files = spec.get("benchmark_files_for_leakage_check", [])
        bench_index = _load_benchmark_texts(repo_root, bench_files)
        for bench_rel, text_to_ref in bench_index.items():
            if not (repo_root / bench_rel).exists():
                leakage_report[bench_rel] = {"status": "file_missing", "exact_matches": 0, "matches": []}
                warnings.append(f"Benchmark file missing for leakage check: {bench_rel}")
                continue
            matches: list[dict[str, Any]] = []
            for split_name, pairs in split_texts_map.items():
                for row_idx, norm in pairs:
                    if norm in text_to_ref:
                        matches.append(
                            {
                                "split": split_name,
                                "row_index": row_idx,
                                "benchmark_ref": text_to_ref[norm],
                            }
                        )
            leakage_report[bench_rel] = {
                "status": "checked",
                "benchmark_texts_indexed": len(text_to_ref),
                "exact_matches": len(matches),
                "matches": matches[:25],
            }
            if matches:
                warnings.append(
                    f"Potential benchmark leakage: {len(matches)} exact normalized match(es) against {bench_rel}."
                )

    verdict = "PASS" if not errors else "FAIL"
    return {
        "schema_version": 1,
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_key": dataset_key,
        "dataset_id": spec["dataset_id"],
        "revision": spec["revision"],
        "source_url": spec.get("source_url"),
        "local_dir": str(spec["local_dir"]),
        "resolved_local_dir": str(raw_dir),
        "download_status": "local_existing_not_redownloaded",
        "parquet_backend": parquet_backend,
        "verdict": verdict,
        "errors": errors,
        "warnings": warnings,
        "runtime": collect_runtime_info(),
        "files": file_records,
        "unexpected_files": unexpected_files,
        "splits": splits_report,
        "duplicates": duplicates_report,
        "licenses": licenses_report,
        "leakage_check": leakage_report,
    }


def format_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Dataset Verification: {report['dataset_id']} @ {report['revision']}",
        f"Local dir: {report['resolved_local_dir']}",
        f"Verdict: {report['verdict']}",
        f"Parquet backend: {report.get('parquet_backend') or 'skipped/unavailable'}",
        "",
        "Files:",
    ]
    for f in report.get("files", []):
        status = "OK" if f["exists"] else "MISSING"
        sha_flag = {True: "sha=MATCH", False: "sha=MISMATCH", None: "sha=RECORDED"}[f["sha256_match"]]
        lines.append(
            f"  [{status}] {f['path']} | bytes={f['size_bytes']} (expected={f['expected_bytes']}) | {sha_flag} | {f['sha256'] or '-'}"
        )

    if report.get("splits"):
        lines.append("")
        lines.append("Splits:")
        for split_name, info in report["splits"].items():
            lines.append(
                f"  - {split_name}: rows={info['row_count']} (expected={info['expected_rows']}), "
                f"nulls={info['total_nulls']}, cols={info['columns']}, "
                f"labels={info['label_distribution']}, within_dups={info['within_split_duplicate_rows']}"
            )
        cross = report.get("duplicates", {}).get("cross_split_overlap_unique_texts", {})
        if cross:
            lines.append(f"  - cross-split exact overlaps: {cross}")

    if report.get("leakage_check"):
        lines.append("")
        lines.append("Benchmark leakage check (exact normalized text):")
        for bench_file, info in report["leakage_check"].items():
            lines.append(f"  - {bench_file}: status={info['status']}, exact_matches={info['exact_matches']}")

    if report.get("warnings"):
        lines.append("")
        lines.append("Warnings:")
        for w in report["warnings"]:
            lines.append(f"  ! {w}")

    if report.get("errors"):
        lines.append("")
        lines.append("Errors:")
        for e in report["errors"]:
            lines.append(f"  X {e}")

    return "\n".join(lines)


def write_json_safe(path: Path, payload: dict[str, Any], overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing file: {path}. Pass --overwrite to replace it."
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only integrity, schema, duplicate, license, and leakage verifier for local datasets."
    )
    parser.add_argument(
        "--dataset",
        default=_DEFAULT_DATASET_KEY,
        help=f"Dataset key in sources.json (default: {_DEFAULT_DATASET_KEY})",
    )
    parser.add_argument(
        "--sources",
        type=Path,
        default=_DEFAULT_SOURCES_PATH,
        help="Path to sources.json manifest catalog",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=_REPO_ROOT,
        help="Path to WardenAI repository root",
    )
    parser.add_argument(
        "--raw-dir",
        type=Path,
        default=None,
        help="Optional explicit path to raw dataset folder (overrides sources.json local_dir)",
    )
    parser.add_argument(
        "--skip-parquet",
        action="store_true",
        help="Verify file presence, sizes, SHA-256, and README licenses without reading Parquet files",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write verification report JSON (refuses overwrite unless --overwrite)",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting --json-out if it already exists",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = verify_dataset(
        dataset_key=args.dataset,
        sources_path=args.sources.resolve(),
        repo_root=args.repo_root.resolve(),
        raw_dir_override=args.raw_dir,
        skip_parquet=args.skip_parquet,
    )
    print(format_summary(report))
    if args.json_out is not None:
        write_json_safe(args.json_out.resolve(), report, overwrite=args.overwrite)
        print(f"\nWrote verification JSON: {args.json_out.resolve()}")
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
