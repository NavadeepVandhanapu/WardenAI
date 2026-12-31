"""Read-only SHA-256 verifier and manifest builder for the 11-dataset WardenAI collection.

Strictly non-destructive:
- Zero network calls and zero downloads.
- Never modifies anything under data_pipeline/raw/.
- Reuses existing verify_dataset.py for deepset/prompt-injections without altering it.
- Refuses to overwrite existing manifest/report outputs unless --overwrite is passed.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any
import zipfile

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from verify_dataset import (  # noqa: E402
    _DEFAULT_SOURCES_PATH,
    _REPO_ROOT,
    collect_runtime_info,
    read_parquet_columns,
    sha256_file,
    verify_dataset,
    write_json_safe,
)

_DEFAULT_CATALOG = _REPO_ROOT / "data_pipeline" / "manifests" / "collection_11_sources.json"
_DEFAULT_MANIFEST_OUT = _REPO_ROOT / "data_pipeline" / "manifests" / "collection_11_manifest.json"
_DEFAULT_REPORT_OUT = _REPO_ROOT / "data_pipeline" / "reports" / "collection_11_audit.md"


def _inspect_file_records(path: Path, skip_content: bool = False) -> dict[str, Any]:
    """Count records & extract lightweight column/label metadata without loading bloated logs."""
    if skip_content:
        return {"status": "skipped"}

    suffix = path.suffix.lower()
    if suffix == ".parquet":
        try:
            parsed = read_parquet_columns(path)
        except RuntimeError as exc:
            return {"status": "unavailable", "reason": str(exc)}
        label_info: dict[str, Any] = {}
        for col in ("label", "labels", "attack_attempt"):
            if col in parsed["data"]:
                counts: dict[str, int] = {}
                for v in parsed["data"][col]:
                    key = str(v)
                    counts[key] = counts.get(key, 0) + 1
                if len(counts) <= 20:
                    label_info[col] = dict(sorted(counts.items()))
        return {
            "status": "inspected",
            "format": "parquet",
            "backend": parsed["backend"],
            "rows": parsed["row_count"],
            "columns": parsed["columns"],
            "null_counts": parsed["null_counts"],
            "label_distributions": label_info,
        }

    if suffix == ".csv":
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            cols = list(reader.fieldnames or [])
            rows = 0
            for _ in reader:
                rows += 1
        return {"status": "inspected", "format": "csv", "rows": rows, "columns": cols}

    if suffix == ".jsonl":
        rows = 0
        sample_keys: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                if rows == 0:
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            sample_keys = sorted(obj.keys())
                    except json.JSONDecodeError:
                        pass
                rows += 1
        return {"status": "inspected", "format": "jsonl", "rows": rows, "sample_keys": sample_keys}

    if suffix == ".json" and "labelled_unique_submissions" in path.name:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(obj, dict):
            attempts: dict[str, int] = {}
            reasons: dict[str, int] = {}
            for val in obj.values():
                if isinstance(val, dict):
                    a = str(val.get("attack_attempt", "unknown"))
                    r = str(val.get("reason", "unknown"))
                    attempts[a] = attempts.get(a, 0) + 1
                    reasons[r] = reasons.get(r, 0) + 1
            return {
                "status": "inspected",
                "format": "llmail_keyed_json",
                "rows": len(obj),
                "label_distributions": {
                    "attack_attempt": dict(sorted(attempts.items())),
                    "reason": dict(sorted(reasons.items())),
                },
            }

    if suffix == ".zip":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                bad = zf.testzip()
                entries = len(zf.namelist())
            return {
                "status": "inspected",
                "format": "zip",
                "zip_entries": entries,
                "crc_ok": bad is None,
                "first_bad_entry": bad,
            }
        except zipfile.BadZipFile as exc:
            return {"status": "error", "format": "zip", "crc_ok": False, "reason": str(exc)}

    return {"status": "metadata_only", "format": suffix.lstrip(".") or "unknown"}


def verify_collection(
    catalog_path: Path = _DEFAULT_CATALOG,
    deepset_sources_path: Path = _DEFAULT_SOURCES_PATH,
    repo_root: Path = _REPO_ROOT,
    skip_content: bool = False,
) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    results: dict[str, Any] = {}
    summary_counts = {"VERIFIED": 0, "NOT_DOWNLOADED": 0, "INCOMPLETE_OR_FAILED": 0}

    for key, entry in catalog.get("datasets", {}).items():
        if key == "deepset_prompt_injections" and deepset_sources_path.exists():
            ds_report = verify_dataset(
                dataset_key="deepset_prompt_injections",
                sources_path=deepset_sources_path,
                repo_root=repo_root,
                skip_parquet=skip_content,
            )
            raw_dir = repo_root / Path(*entry["local_dir"].split("/"))
            status = (
                "NOT_DOWNLOADED"
                if not raw_dir.exists()
                else ("VERIFIED" if ds_report["verdict"] == "PASS" else "INCOMPLETE_OR_FAILED")
            )
            summary_counts[status] += 1
            results[key] = {
                "order": entry["order"],
                "dataset_id": entry["dataset_id"],
                "host": entry["host"],
                "revision": entry["revision"],
                "license": entry["license_verified"],
                "download_policy": entry["download_policy"],
                "local_dir": entry["local_dir"],
                "status": status,
                "delegated_to": "verify_dataset.py",
                "detail": ds_report,
            }
            continue

        raw_dir = repo_root / Path(*entry["local_dir"].split("/"))
        if not raw_dir.exists():
            summary_counts["NOT_DOWNLOADED"] += 1
            results[key] = {
                "order": entry["order"],
                "dataset_id": entry["dataset_id"],
                "host": entry["host"],
                "revision": entry["revision"],
                "license": entry["license_verified"],
                "download_policy": entry["download_policy"],
                "local_dir": entry["local_dir"],
                "status": "NOT_DOWNLOADED",
                "files": [],
                "errors": [],
            }
            continue

        file_results: list[dict[str, Any]] = []
        errors: list[str] = []
        for f in entry.get("files", []):
            rel = f["path"].replace("\\", "/")
            full = raw_dir / Path(*rel.split("/"))
            if not full.exists():
                errors.append(f"Missing file: {rel}")
                file_results.append(
                    {
                        "path": rel,
                        "exists": False,
                        "size_bytes": None,
                        "expected_bytes": f.get("expected_bytes"),
                        "sha256": None,
                        "expected_sha256": f.get("expected_sha256"),
                        "sha256_match": False if f.get("expected_sha256") else None,
                    }
                )
                continue

            size_bytes = full.stat().st_size
            actual_sha = sha256_file(full)
            exp_bytes = f.get("expected_bytes")
            exp_sha = f.get("expected_sha256")
            size_match = (size_bytes == exp_bytes) if exp_bytes is not None else None
            sha_match = (actual_sha.lower() == exp_sha.lower()) if exp_sha is not None else None

            if size_match is False and rel.endswith((".parquet", ".csv", ".jsonl", ".json")):
                errors.append(f"Size mismatch for {rel}: actual={size_bytes}, expected={exp_bytes}")
            if sha_match is False:
                errors.append(f"SHA-256 mismatch for {rel}: actual={actual_sha}, expected={exp_sha}")

            content_info = _inspect_file_records(full, skip_content=skip_content)
            if content_info.get("crc_ok") is False:
                errors.append(f"Corrupt ZIP archive: {rel}")

            file_results.append(
                {
                    "path": rel,
                    "exists": True,
                    "size_bytes": size_bytes,
                    "expected_bytes": exp_bytes,
                    "size_match": size_match,
                    "sha256": actual_sha,
                    "expected_sha256": exp_sha,
                    "sha256_match": sha_match,
                    "hash_source": f.get("hash_source"),
                    "content": content_info,
                }
            )

        status = "VERIFIED" if not errors else "INCOMPLETE_OR_FAILED"
        summary_counts[status] += 1
        results[key] = {
            "order": entry["order"],
            "dataset_id": entry["dataset_id"],
            "host": entry["host"],
            "revision": entry["revision"],
            "license": entry["license_verified"],
            "download_policy": entry["download_policy"],
            "local_dir": entry["local_dir"],
            "status": status,
            "files": file_results,
            "errors": errors,
        }

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "runtime": collect_runtime_info(),
        "summary": summary_counts,
        "on_hold_datasets": catalog.get("on_hold_datasets", []),
        "datasets": results,
    }


def render_report(manifest: dict[str, Any]) -> str:
    s = manifest["summary"]
    lines = [
        "# WardenAI 11-Dataset Collection Verification Report",
        "",
        f"- **Generated (UTC):** `{manifest['generated_at_utc']}`",
        f"- **Python / OS:** `{manifest['runtime']['python']}` / `{manifest['runtime']['os']}`",
        f"- **Status summary:** Verified={s['VERIFIED']}, Not downloaded={s['NOT_DOWNLOADED']}, Incomplete/Failed={s['INCOMPLETE_OR_FAILED']}",
        "",
        "| # | Dataset | Host | Revision | Status | Files Present | Errors |",
        "| - | --- | --- | --- | --- | ---: | ---: |",
    ]
    for key, info in sorted(manifest["datasets"].items(), key=lambda kv: kv[1]["order"]):
        if info.get("delegated_to"):
            files_list = info["detail"].get("files", [])
            present = sum(1 for f in files_list if f.get("exists"))
            errs = len(info["detail"].get("errors", []))
        else:
            files_list = info.get("files", [])
            present = sum(1 for f in files_list if f.get("exists"))
            errs = len(info.get("errors", []))
        lines.append(
            f"| {info['order']} | `{info['dataset_id']}` | `{info['host']}` | "
            f"`{info['revision'][:12]}` | **{info['status']}** | {present}/{len(files_list)} | {errs} |"
        )

    lines.extend(["", "## On-Hold Datasets", ""])
    for hold in manifest.get("on_hold_datasets", []):
        lines.append(f"- `{hold['dataset_id']}` — **{hold['status']}**: {hold['reason']}")

    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only SHA-256 verifier and manifest builder for the 11-dataset collection.")
    parser.add_argument("--catalog", type=Path, default=_DEFAULT_CATALOG)
    parser.add_argument("--deepset-sources", type=Path, default=_DEFAULT_SOURCES_PATH)
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--manifest-out", type=Path, default=_DEFAULT_MANIFEST_OUT)
    parser.add_argument("--report-out", type=Path, default=_DEFAULT_REPORT_OUT)
    parser.add_argument("--skip-content", action="store_true", help="Hash/size check only (skip Parquet/CSV/JSON record counts)")
    parser.add_argument("--write", action="store_true", help="Write manifest JSON and Markdown report")
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting existing manifest/report outputs")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = verify_collection(
        catalog_path=args.catalog.resolve(),
        deepset_sources_path=args.deepset_sources.resolve(),
        repo_root=args.repo_root.resolve(),
        skip_content=args.skip_content,
    )
    print(json.dumps(manifest["summary"], indent=2))
    for key, info in sorted(manifest["datasets"].items(), key=lambda kv: kv[1]["order"]):
        print(f"  [{info['order']:>2}] {info['status']:20} {info['dataset_id']} @ {info['revision'][:12]}")
        for err in info.get("errors", []):
            print(f"       X {err}")

    if args.write:
        m_out = args.manifest_out.resolve()
        r_out = args.report_out.resolve()
        if not args.overwrite:
            for target in (m_out, r_out):
                if target.exists():
                    print(f"\nRefusing to overwrite existing file: {target}. Pass --overwrite.", file=sys.stderr)
                    return 1
        write_json_safe(m_out, manifest, overwrite=args.overwrite)
        r_out.parent.mkdir(parents=True, exist_ok=True)
        r_out.write_text(render_report(manifest), encoding="utf-8")
        print(f"\nWrote manifest: {m_out}")
        print(f"Wrote report:   {r_out}")

    return 0 if manifest["summary"]["INCOMPLETE_OR_FAILED"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
