"""Conservative Windows-safe dataset downloader for WardenAI.

This version intentionally restarts interrupted files from byte zero rather than
using HTTP Range. This avoids unsafe resume behavior when servers/proxies return
invalid or inconsistent Content-Range responses.

Safety:
- Protects the already-local Deepset dataset and both on-hold datasets.
- Never replaces an existing final file.
- Downloads to .part and promotes only after checks pass.
- Checks expected size and trusted SHA-256 when supplied.
- Reports downloads without a trusted SHA-256 as DOWNLOADED_UNVERIFIED.
- Does not treat HTTP 416 or a partial file as a completed download.
- Does not modify application code, guards, benchmarks, or Git state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

_CHUNK_SIZE = 1024 * 1024
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CATALOG = _REPO_ROOT / "data_pipeline" / "manifests" / "collection_11_sources.json"
_BLOCKED_IDS = {
    "deepset/prompt-injections",
    "allenai/wildjailbreak",
    "uiuc-kang-lab/injecagent",
}
_USER_AGENT = "WardenAI-DataPipeline-Downloader/2.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def load_catalog(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("datasets"), dict):
        raise ValueError("Catalog must contain a 'datasets' object.")
    return data


def safe_relative_path(value: str) -> Path:
    # Catalog paths must be relative and must not escape the dataset directory.
    p = Path(value)
    if p.is_absolute() or not p.parts or any(part in ("..", "") for part in p.parts):
        raise ValueError(f"Unsafe catalog file path: {value!r}")
    return p


def verify_file(path: Path, expected_bytes: int | None, expected_sha256: str | None) -> tuple[bool, str]:
    actual_bytes = path.stat().st_size
    if expected_bytes is not None and actual_bytes != expected_bytes:
        return False, f"size mismatch (actual={actual_bytes}, expected={expected_bytes})"
    if expected_sha256:
        actual_sha = sha256_file(path)
        if actual_sha.lower() != expected_sha256.lower():
            return False, f"SHA-256 mismatch (actual={actual_sha}, expected={expected_sha256})"
        return True, f"size and SHA-256 match ({actual_sha})"
    if expected_bytes is not None:
        return False, f"size matches ({actual_bytes} bytes), but no trusted SHA-256 is available"
    return False, "no trusted size or SHA-256 is available"


def download_file(
    url: str,
    dest: Path,
    expected_bytes: int | None,
    expected_sha256: str | None,
    timeout: int = 60,
    max_retries: int = 4,
) -> str:
    """Download from scratch to .part, validate, then atomically create dest."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only absolute HTTPS URLs are allowed: {url!r}")

    if dest.exists():
        ok, reason = verify_file(dest, expected_bytes, expected_sha256)
        if expected_sha256 and ok:
            return "SKIPPED_VERIFIED"
        raise FileExistsError(
            f"Destination already exists; refusing to overwrite it. {reason}. "
            f"Inspect manually: {dest}"
        )

    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")

    # A previous .part is not trusted as resumable data. Restart from zero.
    if part.exists():
        print(f"    restarting and replacing stale partial file: {part.name}", flush=True)
        part.unlink()

    for attempt in range(1, max_retries + 1):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": _USER_AGENT, "Accept-Encoding": "identity"},
            )
            downloaded = 0
            last_print = time.monotonic()

            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise IOError(f"Unexpected HTTP status {status}; expected 200")

                content_length = response.headers.get("Content-Length")
                if expected_bytes is not None and content_length and content_length.isdigit():
                    if int(content_length) != expected_bytes:
                        raise IOError(
                            f"HTTP Content-Length mismatch: {content_length} vs catalog {expected_bytes}"
                        )

                with part.open("wb") as output:
                    while True:
                        chunk = response.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        output.write(chunk)
                        downloaded += len(chunk)
                        now = time.monotonic()
                        if now - last_print >= 2:
                            total = expected_bytes
                            if total:
                                pct = downloaded * 100 / total
                                print(f"    progress: {downloaded:,}/{total:,} B ({pct:.1f}%)", flush=True)
                            else:
                                print(f"    progress: {downloaded:,} B", flush=True)
                            last_print = now

            actual_bytes = part.stat().st_size
            if expected_bytes is not None and actual_bytes != expected_bytes:
                raise IOError(f"Size mismatch: downloaded {actual_bytes} B, expected {expected_bytes} B")

            actual_sha = sha256_file(part)
            if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
                raise IOError(f"SHA-256 mismatch: got {actual_sha}, expected {expected_sha256}")

            # Do not overwrite a destination that appeared during the download.
            # os.rename on Windows fails if the destination already exists.
            if dest.exists():
                raise FileExistsError(f"Destination appeared during download; refusing to overwrite: {dest}")
            os.rename(part, dest)

            if expected_sha256:
                return "DOWNLOADED_VERIFIED"
            return "DOWNLOADED_UNVERIFIED"

        except urllib.error.HTTPError as exc:
            part.unlink(missing_ok=True)
            if attempt == max_retries:
                raise RuntimeError(f"HTTP {exc.code} downloading {url}: {exc.reason}") from exc
            wait = min(30, 2 ** attempt)
            print(f"    HTTP {exc.code} on attempt {attempt}/{max_retries}; retrying in {wait}s", flush=True)
            time.sleep(wait)
        except (urllib.error.URLError, TimeoutError, OSError, IOError) as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Download failed after {max_retries} attempts: {exc}") from exc
            wait = min(30, 2 ** attempt)
            print(f"    Download error ({exc}) on attempt {attempt}/{max_retries}; retrying in {wait}s", flush=True)
            time.sleep(wait)

    raise RuntimeError(f"Unexpected retry exhaustion for {url}")


def fmt_size(num: int | None) -> str:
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
    entries = catalog["datasets"]
    selected: list[dict[str, Any]] = []

    if requested:
        for key in requested:
            if key.lower() in _BLOCKED_IDS or key.lower() == "deepset_prompt_injections":
                raise SystemExit(f"BLOCKED: {key!r} is protected or on hold.")
            if key not in entries:
                raise SystemExit(f"Unknown dataset key {key!r}. Available: {', '.join(sorted(entries))}")
            entry = entries[key]
            if entry["dataset_id"].lower() in _BLOCKED_IDS or entry.get("download_policy") != "download_on_windows":
                raise SystemExit(f"BLOCKED: {entry['dataset_id']} has policy {entry.get('download_policy')!r}.")
            selected.append(entry)
    elif all_missing:
        for entry in entries.values():
            if entry["dataset_id"].lower() in _BLOCKED_IDS:
                continue
            if entry.get("download_policy") != "download_on_windows":
                continue
            if entry.get("host") == "github" and not include_github:
                continue
            selected.append(entry)
    else:
        raise SystemExit("Specify --dataset <key> or --all-missing.")

    return sorted(selected, key=lambda item: int(item.get("order") or 999))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Conservative WardenAI dataset downloader.")
    parser.add_argument("--catalog", type=Path, default=_DEFAULT_CATALOG)
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--dataset", action="append", dest="datasets")
    parser.add_argument("--all-missing", action="store_true")
    parser.add_argument("--include-github", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--max-retries", type=int, default=4)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.timeout <= 0 or args.max_retries <= 0:
        raise SystemExit("--timeout and --max-retries must be positive integers.")

    repo_root = args.repo_root.resolve()
    catalog = load_catalog(args.catalog.resolve())
    selected = select_datasets(catalog, args.datasets, args.all_missing, args.include_github)

    total_bytes = sum(entry.get("selected_download_bytes") or 0 for entry in selected)
    print(f"Selected {len(selected)} dataset(s) | known payload sum: {fmt_size(total_bytes)}")
    print("Protected: Deepset (already local); WildJailbreak and InjecAgent (ON HOLD)")
    print("Resume mode: disabled; interrupted .part files restart from byte zero.")
    print("")

    if args.dry_run:
        for entry in selected:
            local_dir = safe_relative_path(entry["local_dir"])
            raw_dir = repo_root / local_dir
            print(f"[{entry['order']:>2}] {entry['dataset_id']} ({entry['host']}) @ {entry['revision'][:12]}")
            print(f"     destination: {raw_dir}")
            print(f"     license metadata: {entry.get('license_verified')}")
            for file_info in entry.get("files", []):
                relative = safe_relative_path(file_info["path"])
                destination = raw_dir / relative
                part = destination.with_name(destination.name + ".part")
                state = "EXISTS" if destination.exists() else ("STALE_PART" if part.exists() else "MISSING")
                has_hash = bool(file_info.get("expected_sha256"))
                print(
                    f"     - [{state:10}] {relative.as_posix()} | "
                    f"size={fmt_size(file_info.get('expected_bytes'))} | trusted_sha256={'yes' if has_hash else 'no'}"
                )
        print("\nDry run complete. No files were downloaded or modified.")
        return 0

    counts = {
        "DOWNLOADED_VERIFIED": 0,
        "DOWNLOADED_UNVERIFIED": 0,
        "SKIPPED_VERIFIED": 0,
        "FAILED": 0,
    }

    for entry in selected:
        raw_dir = repo_root / safe_relative_path(entry["local_dir"])
        print(f"=== [{entry['order']:>2}] {entry['dataset_id']} @ {entry['revision'][:12]} ===")
        for file_info in entry.get("files", []):
            url = file_info.get("download_url")
            if not url:
                print(f"  [SKIP] {file_info['path']} (no download URL)")
                continue
            relative = safe_relative_path(file_info["path"])
            destination = raw_dir / relative
            print(f"  -> {relative.as_posix()} ({fmt_size(file_info.get('expected_bytes'))})", flush=True)
            try:
                result = download_file(
                    url=url,
                    dest=destination,
                    expected_bytes=file_info.get("expected_bytes"),
                    expected_sha256=file_info.get("expected_sha256"),
                    timeout=args.timeout,
                    max_retries=args.max_retries,
                )
                counts[result] += 1
                print(f"     [{result}] {destination}")
            except Exception as exc:
                counts["FAILED"] += 1
                print(f"     [FAILED] {destination}: {exc}", file=sys.stderr)

    print("\nSummary:", json.dumps(counts, sort_keys=True))
    return 0 if counts["FAILED"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
