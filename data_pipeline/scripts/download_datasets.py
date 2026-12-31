"""Resumable, overwrite-safe Windows-compatible dataset downloader for WardenAI.

Safety guarantees:
- Pure Python stdlib (no extra packages required).
- Hard-blocks re-downloading deepset/prompt-injections (already on Windows).
- Hard-blocks on-hold datasets (allenai/wildjailbreak, uiuc-kang-lab/InjecAgent).
- Never overwrites an already-existing final file (skips if valid; reports conflict
  if mismatched unless --force-replace is explicitly passed).
- Resumes partial downloads via HTTP Range requests into a <file>.part temp file
  and atomically renames only after byte-size and SHA-256 verification succeed.
- Never modifies existing application code, guards, benchmarks, or git state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request
from typing import Any

_CHUNK_SIZE = 1024 * 1024
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CATALOG = _REPO_ROOT / "data_pipeline" / "manifests" / "collection_11_sources.json"
_BLOCKED_IDS = {
    "deepset/prompt-injections",
    "allenai/wildjailbreak",
    "uiuc-kang-lab/injecagent",
}
_USER_AGENT = "WardenAI-DataPipeline-Downloader/1.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_catalog(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _verify_existing_file(path: Path, expected_bytes: int | None, expected_sha256: str | None) -> tuple[bool, str]:
    actual_bytes = path.stat().st_size
    if expected_bytes is not None and actual_bytes != expected_bytes:
        return False, f"size mismatch (actual={actual_bytes}, expected={expected_bytes})"
    if expected_sha256 is not None:
        actual_sha = sha256_file(path)
        if actual_sha.lower() != expected_sha256.lower():
            return False, f"sha256 mismatch (actual={actual_sha}, expected={expected_sha256})"
    return True, "ok"


def download_file_resumable(
    url: str,
    dest: Path,
    expected_bytes: int | None,
    expected_sha256: str | None,
    timeout: int = 60,
    max_retries: int = 4,
    force_replace: bool = False,
) -> str:
    """Download a single URL to dest via <dest>.part with HTTP Range resume."""
    if dest.exists():
        ok, reason = _verify_existing_file(dest, expected_bytes, expected_sha256)
        if ok:
            return "SKIPPED_VERIFIED"
        if not force_replace:
            raise FileExistsError(
                f"Existing file failed check ({reason}); refusing to overwrite {dest}. "
                "Inspect it manually or re-run with --force-replace."
            )

    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")

    for attempt in range(1, max_retries + 1):
        existing_part = part.stat().st_size if part.exists() else 0
        headers = {"User-Agent": _USER_AGENT}
        if existing_part > 0:
            headers["Range"] = f"bytes={existing_part}-"

        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if existing_part > 0 and status == 206:
                    mode = "ab"
                    downloaded = existing_part
                else:
                    # Server ignored Range or starting fresh
                    mode = "wb"
                    downloaded = 0

                total_hint = expected_bytes
                if total_hint is None:
                    cl = resp.headers.get("Content-Length")
                    if cl and cl.isdigit():
                        total_hint = downloaded + int(cl)

                last_print = time.monotonic()
                with part.open(mode) as out:
                    while True:
                        chunk = resp.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        out.write(chunk)
                        downloaded += len(chunk)
                        now = time.monotonic()
                        if now - last_print >= 2.0:
                            if total_hint:
                                pct = (downloaded / total_hint) * 100.0
                                print(
                                    f"    progress: {downloaded:,}/{total_hint:,} B ({pct:.1f}%)",
                                    flush=True,
                                )
                            else:
                                print(f"    progress: {downloaded:,} B", flush=True)
                            last_print = now

            # Verify .part before committing atomically
            if expected_bytes is not None and part.stat().st_size != expected_bytes:
                raise IOError(
                    f"Incomplete download for {dest.name}: got {part.stat().st_size} B, expected {expected_bytes} B"
                )
            if expected_sha256 is not None:
                actual_sha = sha256_file(part)
                if actual_sha.lower() != expected_sha256.lower():
                    part.unlink(missing_ok=True)
                    raise IOError(
                        f"SHA-256 mismatch for {dest.name}: got {actual_sha}, expected {expected_sha256} (removed bad .part)"
                    )

            if dest.exists() and force_replace:
                dest.unlink()
            part.replace(dest)
            return "DOWNLOADED_VERIFIED"

        except urllib.error.HTTPError as exc:
            if exc.code == 416 and part.exists():
                # Requested range already covers the whole file; verify .part
                ok, reason = _verify_existing_file(part, expected_bytes, expected_sha256)
                if ok:
                    if dest.exists() and force_replace:
                        dest.unlink()
                    part.replace(dest)
                    return "RESUMED_ALREADY_COMPLETE"
                part.unlink(missing_ok=True)
            if attempt == max_retries:
                raise RuntimeError(f"HTTP {exc.code} downloading {url}: {exc.reason}") from exc
            wait = min(30, 2 ** attempt)
            print(f"    HTTP {exc.code} on attempt {attempt}/{max_retries}; retrying in {wait}s...", flush=True)
            time.sleep(wait)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Failed downloading {url} after {max_retries} attempts: {exc}") from exc
            wait = min(30, 2 ** attempt)
            print(f"    Network error ({exc}) on attempt {attempt}/{max_retries}; retrying in {wait}s...", flush=True)
            time.sleep(wait)

    raise RuntimeError(f"Unexpected retry exhaustion for {url}")


def _fmt_size(num: int | None) -> str:
    if num is None:
        return "unknown"
    if num >= 1024 * 1024:
        return f"{num / (1024 * 1024):.2f} MiB"
    if num >= 1024:
        return f"{num / 1024:.1f} KiB"
    return f"{num} B"


def select_datasets(
    catalog: dict[str, Any],
    requested: list[str] | None,
    all_missing: bool,
    include_github: bool,
) -> list[dict[str, Any]]:
    all_entries = catalog.get("datasets", {})
    selected: list[dict[str, Any]] = []

    if requested:
        for key in requested:
            if key.lower() in _BLOCKED_IDS or key == "deepset_prompt_injections":
                raise SystemExit(
                    f"BLOCKED: '{key}' is protected (already downloaded on Windows or ON HOLD). Refusing to download."
                )
            if key not in all_entries:
                available = ", ".join(sorted(all_entries))
                raise SystemExit(f"Unknown dataset key '{key}'. Available: {available}")
            entry = all_entries[key]
            if entry["dataset_id"].lower() in _BLOCKED_IDS or entry.get("download_policy") != "download_on_windows":
                raise SystemExit(
                    f"BLOCKED: '{entry['dataset_id']}' has download_policy={entry.get('download_policy')}. Refusing to download."
                )
            selected.append(entry)
    elif all_missing:
        for entry in all_entries.values():
            if entry["dataset_id"].lower() in _BLOCKED_IDS:
                continue
            if entry.get("download_policy") != "download_on_windows":
                continue
            if entry.get("host") == "github" and not include_github:
                continue
            selected.append(entry)
    else:
        raise SystemExit("Specify --dataset <key> (repeatable) or --all-missing.")

    selected.sort(key=lambda e: int(e.get("order") or 999))
    return selected


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Resumable, overwrite-safe downloader for the WardenAI 11-dataset collection (Windows-friendly)."
    )
    parser.add_argument("--catalog", type=Path, default=_DEFAULT_CATALOG, help="Path to collection_11_sources.json")
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT, help="Path to WardenAI repository root")
    parser.add_argument("--dataset", action="append", dest="datasets", help="Dataset key to download (repeatable)")
    parser.add_argument("--all-missing", action="store_true", help="Process all missing downloadable datasets")
    parser.add_argument(
        "--include-github",
        action="store_true",
        help="Include GitHub commit-archive datasets (agentdojo, bipia) when using --all-missing",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print download plan without network calls")
    parser.add_argument(
        "--force-replace",
        action="store_true",
        help="Allow replacing an existing file ONLY if it fails size/SHA-256 verification",
    )
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds (default: 60)")
    parser.add_argument("--max-retries", type=int, default=4, help="Retries per file (default: 4)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    catalog = load_catalog(args.catalog.resolve())
    selected = select_datasets(catalog, args.datasets, args.all_missing, args.include_github)

    total_planned_bytes = sum(e.get("selected_download_bytes") or 0 for e in selected)
    print(f"Selected {len(selected)} dataset(s) | known HF payload sum: {_fmt_size(total_planned_bytes)}")
    print("Protected / skipped by policy: deepset/prompt-injections (local Windows), allenai/wildjailbreak (ON HOLD), uiuc-kang-lab/InjecAgent (ON HOLD)")
    print("")

    if args.dry_run:
        for entry in selected:
            raw_dir = repo_root / Path(*entry["local_dir"].split("/"))
            print(f"[{entry['order']:>2}] {entry['dataset_id']} ({entry['host']}) @ {entry['revision'][:12]} -> {raw_dir}")
            print(f"     license: {entry['license_verified']} | size: {_fmt_size(entry.get('selected_download_bytes'))}")
            for f in entry["files"]:
                dest = raw_dir / Path(*f["path"].split("/"))
                state = "EXISTS" if dest.exists() else ("PARTIAL" if dest.with_name(dest.name + ".part").exists() else "MISSING")
                print(f"     - [{state:7}] {f['path']} ({_fmt_size(f.get('expected_bytes'))})")
        print("\nDry run complete. No files were downloaded or modified.")
        return 0

    counts = {"DOWNLOADED_VERIFIED": 0, "SKIPPED_VERIFIED": 0, "RESUMED_ALREADY_COMPLETE": 0, "FAILED": 0}
    for entry in selected:
        raw_dir = repo_root / Path(*entry["local_dir"].split("/"))
        print(f"=== [{entry['order']:>2}] {entry['dataset_id']} @ {entry['revision'][:12]} ===")
        for f in entry["files"]:
            url = f.get("download_url")
            if not url:
                print(f"  [SKIP] {f['path']} (no download_url)")
                continue
            dest = raw_dir / Path(*f["path"].split("/"))
            print(f"  -> {f['path']} ({_fmt_size(f.get('expected_bytes'))})", flush=True)
            try:
                result = download_file_resumable(
                    url=url,
                    dest=dest,
                    expected_bytes=f.get("expected_bytes"),
                    expected_sha256=f.get("expected_sha256"),
                    timeout=args.timeout,
                    max_retries=args.max_retries,
                    force_replace=args.force_replace,
                )
                counts[result] = counts.get(result, 0) + 1
                print(f"     [{result}] {dest}")
            except Exception as exc:
                counts["FAILED"] += 1
                print(f"     [FAILED] {dest}: {exc}", file=sys.stderr)

    print("\nSummary:", json.dumps(counts))
    return 0 if counts["FAILED"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
