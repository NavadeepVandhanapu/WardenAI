"""Generate reproducible dataset manifest JSON and Markdown audit report.

Strictly non-destructive:
- Reuses verify_dataset.py (read-only on data_pipeline/raw/, zero network calls).
- Never overwrites existing manifest or report files unless --overwrite is passed.
- Refuses to emit a manifest for a FAILED verification unless --allow-fail is passed.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from verify_dataset import (  # noqa: E402
    _DEFAULT_DATASET_KEY,
    _DEFAULT_SOURCES_PATH,
    _REPO_ROOT,
    format_summary,
    verify_dataset,
    write_json_safe,
)


def _fmt_bytes(value: int | None) -> str:
    return "-" if value is None else f"{value:,}"


def _fmt_sha_status(match: bool | None) -> str:
    if match is True:
        return "MATCH"
    if match is False:
        return "MISMATCH"
    return "RECORDED (no upstream LFS hash)"


def render_markdown_report(manifest: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# Dataset Audit Report: `{manifest['dataset_id']}`",
        "",
        f"- **Dataset key:** `{manifest['dataset_key']}`",
        f"- **Revision:** `{manifest['revision']}`",
        f"- **Local path:** `{manifest['local_dir']}`",
        f"- **Verified at (UTC):** `{manifest['verified_at_utc']}`",
        f"- **Verdict:** **{manifest['verdict']}**",
        f"- **Download status:** `{manifest['download_status']}`",
        f"- **Parquet backend:** `{manifest.get('parquet_backend') or 'skipped/unavailable'}`",
        f"- **Python / OS:** `{manifest['runtime']['python']}` / `{manifest['runtime']['os']}`",
        "",
        "## Installed Data Packages",
        "",
    ]

    for pkg, ver in manifest.get("runtime", {}).get("packages", {}).items():
        lines.append(f"- `{pkg}`: `{ver or 'not installed'}`")

    lines.extend(
        [
            "",
            "## Files & SHA-256 Verification",
            "",
            "| Path | Exists | Size (bytes) | Expected (bytes) | SHA-256 | Status |",
            "| --- | :---: | ---: | ---: | --- | --- |",
        ]
    )
    for f in manifest.get("files", []):
        sha_display = f"`{f['sha256']}`" if f.get("sha256") else "-"
        lines.append(
            f"| `{f['path']}` | {'Yes' if f['exists'] else 'No'} | "
            f"{_fmt_bytes(f['size_bytes'])} | {_fmt_bytes(f['expected_bytes'])} | "
            f"{sha_display} | {_fmt_sha_status(f['sha256_match'])} |"
        )

    if manifest.get("unexpected_files"):
        lines.extend(["", "**Unexpected extra files:**"])
        for extra in manifest["unexpected_files"]:
            lines.append(f"- `{extra}`")

    licenses = manifest.get("licenses", {})
    upstream = licenses.get("upstream", {})
    local_readme = licenses.get("local_readme", {})
    lines.extend(
        [
            "",
            "## License Audit",
            "",
            f"- **Upstream `cardData.license`:** `{upstream.get('card_data_license')}`",
            f"- **Upstream `dataset_info.license`:** `{upstream.get('dataset_info_license')}`",
            f"- **Local `README.md` top-level `license`:** `{local_readme.get('top_level_license')}`",
            f"- **Local `README.md` `dataset_info.license`:** `{local_readme.get('dataset_info_license')}`",
            f"- **License conflict detected:** `{'YES' if licenses.get('license_conflict') else 'NO'}`",
        ]
    )
    if upstream.get("note"):
        lines.append(f"- **Note:** {upstream['note']}")

    splits = manifest.get("splits", {})
    if splits:
        lines.extend(
            [
                "",
                "## Split Schema, Counts & Quality",
                "",
                "| Split | Rows | Expected | Columns | Nulls | Empty Text | Labels | Unique Norm | Within-Split Dups |",
                "| --- | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: |",
            ]
        )
        for split_name, info in splits.items():
            cols = ", ".join(f"`{c}`" for c in info["columns"])
            labels_str = ", ".join(f"{k}:{v}" for k, v in info["label_distribution"].items())
            lines.append(
                f"| `{split_name}` | {info['row_count']} | {info['expected_rows']} | {cols} | "
                f"{info['total_nulls']} | {info['empty_or_whitespace_text_rows']} | "
                f"`{labels_str}` | {info['unique_normalized_texts']} | {info['within_split_duplicate_rows']} |"
            )

        lines.extend(
            [
                "",
                "### Text Length Stats (characters)",
                "",
                "| Split | Min | Median | P95 | Max |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for split_name, info in splits.items():
            lens = info["text_length_chars"]
            lines.append(
                f"| `{split_name}` | {lens['min']} | {lens['median']} | {lens['p95']} | {lens['max']} |"
            )

        cross = manifest.get("duplicates", {}).get("cross_split_overlap_unique_texts", {})
        if cross:
            lines.extend(["", "### Cross-Split Overlap", ""])
            for pair, count in cross.items():
                lines.append(f"- `{pair}`: **{count}** exact normalized duplicate text(s)")

    leakage = manifest.get("leakage_check", {})
    if leakage:
        lines.extend(
            [
                "",
                "## Benchmark Leakage Check (Exact Normalized Text)",
                "",
                "| Benchmark File | Status | Indexed Texts | Exact Matches |",
                "| --- | --- | ---: | ---: |",
            ]
        )
        for bench_file, info in leakage.items():
            lines.append(
                f"| `{bench_file}` | `{info['status']}` | "
                f"{info.get('benchmark_texts_indexed', 0)} | {info['exact_matches']} |"
            )

    if manifest.get("warnings"):
        lines.extend(["", "## Warnings", ""])
        for w in manifest["warnings"]:
            lines.append(f"- {w}")

    if manifest.get("errors"):
        lines.extend(["", "## Errors", ""])
        for e in manifest["errors"]:
            lines.append(f"- {e}")

    lines.append("")
    return "\n".join(lines)


def write_text_safe(path: Path, content: str, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing file: {path}. Pass --overwrite to replace it."
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify a local raw dataset (read-only) and emit manifest JSON + Markdown report."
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
        help="Optional explicit path to raw dataset directory",
    )
    parser.add_argument(
        "--manifest-out",
        type=Path,
        default=None,
        help="Output manifest JSON path (default: data_pipeline/manifests/<dataset>.json)",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Output audit Markdown path (default: data_pipeline/reports/<dataset>_audit.md)",
    )
    parser.add_argument(
        "--skip-parquet",
        action="store_true",
        help="Skip Parquet reading (verify file presence, sizes, SHA-256, and README licenses only)",
    )
    parser.add_argument(
        "--allow-fail",
        action="store_true",
        help="Write manifest and report even if verification verdict is FAIL",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing manifest/report output files",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    manifest_out = (
        args.manifest_out.resolve()
        if args.manifest_out
        else repo_root / "data_pipeline" / "manifests" / f"{args.dataset}.json"
    )
    report_out = (
        args.report_out.resolve()
        if args.report_out
        else repo_root / "data_pipeline" / "reports" / f"{args.dataset}_audit.md"
    )

    manifest = verify_dataset(
        dataset_key=args.dataset,
        sources_path=args.sources.resolve(),
        repo_root=repo_root,
        raw_dir_override=args.raw_dir,
        skip_parquet=args.skip_parquet,
    )
    print(format_summary(manifest))

    if manifest["verdict"] != "PASS" and not args.allow_fail:
        print(
            "\nVerification FAILED; refusing to write manifest/report. "
            "Pass --allow-fail to record a failing audit.",
            file=sys.stderr,
        )
        return 1

    if not args.overwrite:
        for target in (manifest_out, report_out):
            if target.exists():
                print(
                    f"\nRefusing to overwrite existing file: {target}. Pass --overwrite to replace it.",
                    file=sys.stderr,
                )
                return 1

    write_json_safe(manifest_out, manifest, overwrite=args.overwrite)
    write_text_safe(report_out, render_markdown_report(manifest), overwrite=args.overwrite)
    print(f"\nWrote manifest JSON: {manifest_out}")
    print(f"Wrote audit report:  {report_out}")
    return 0 if manifest["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
