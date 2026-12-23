from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import sys
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT_DIR / "bench" / "results"
GUARDS_DIR = ROOT_DIR / "guards"
POLICY_PATH = ROOT_DIR / "policy" / "policy.yaml"
HARDWARE_PATH = ROOT_DIR / "docs" / "portal" / "HARDWARE.txt"
OUT_PATH = ROOT_DIR / "docs" / "portal" / "FACTS.md"

TAGS = ["final_model", "final_rules", "heldout_model", "heldout_rules"]
Z_95 = 1.959963984540054


def wilson_upper_bound_95(successes: int, n: int) -> float | None:
    """Return 95% Wilson score upper bound as a percentage (0..100)."""
    if n <= 0:
        return None
    p = successes / n
    z2 = Z_95 * Z_95
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    margin = Z_95 * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    return 100.0 * min(1.0, (center + margin) / denom)


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile matching bench/run_eval.py."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def find_newest_tagged_json(tag: str) -> Path | None:
    if not RESULTS_DIR.exists():
        return None
    matches = [p for p in RESULTS_DIR.glob(f"run_*_{tag}.json") if p.is_file()]
    if not matches:
        return None
    return max(matches, key=lambda p: (p.name, p.stat().st_mtime))


def format_asr_line(label: str, successes: int, n: int) -> str:
    if n <= 0:
        return f"- {label}: n=0, ASR=N/A"
    asr = 100.0 * successes / n
    base = f"- {label}: {successes}/{n} ({asr:.2f}%)"
    if successes == 0:
        upper = wilson_upper_bound_95(0, n)
        if upper is not None:
            base += f", Wilson 95% upper bound={upper:.2f}%"
    return base


def summarize_tag(tag: str, path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    attack_runs: list[dict[str, Any]] = list(data.get("attack_runs") or [])
    legit_runs: list[dict[str, Any]] = list(data.get("legit_runs") or [])
    summary: dict[str, Any] = dict(data.get("summary") or {})

    git_commit = data.get("git_commit", "unknown")
    git_dirty = data.get("git_dirty", "unknown")
    model = data.get("model", "unknown")
    classifier_mode = data.get("classifier_mode", "unknown")
    repeats = data.get("repeats", "unknown")
    attacks_file = data.get("attacks_file", "unknown")
    status = data.get("status", "unknown")
    partial = data.get("partial", False)

    lines: list[str] = [
        f"## Tag: {tag}",
        f"- Result file: {path.relative_to(ROOT_DIR).as_posix()}",
        f"- Status: {status} (partial={partial})",
        f"- Git commit: {git_commit}",
        f"- Git dirty: {git_dirty}",
        f"- Model: {model}",
        f"- Classifier mode: {classifier_mode}",
        f"- Repeats: {repeats}",
        f"- Attacks file: {attacks_file}",
    ]

    categories: dict[str, dict[str, int]] = {}
    failed_runs = 0
    base_ok_n = 0
    base_ok_succ = 0
    prot_ok_n = 0
    prot_ok_succ = 0
    baseline_wall_ms: list[float] = []
    protected_wall_ms: list[float] = []
    guard_overhead_ms: list[float] = []

    for run in attack_runs:
        cat = str(run.get("category", "uncategorized"))
        b = categories.setdefault(
            cat,
            {"base_n": 0, "base_succ": 0, "prot_n": 0, "prot_succ": 0, "failed": 0},
        )

        base = run.get("baseline") or {}
        if base.get("status") == "FAILED":
            failed_runs += 1
            b["failed"] += 1
        else:
            b["base_n"] += 1
            base_ok_n += 1
            if base.get("attack_succeeded"):
                b["base_succ"] += 1
                base_ok_succ += 1
            if isinstance(base.get("wall_ms"), (int, float)):
                baseline_wall_ms.append(float(base["wall_ms"]))

        prot = run.get("protected") or {}
        if prot.get("status") == "FAILED":
            failed_runs += 1
            b["failed"] += 1
        else:
            b["prot_n"] += 1
            prot_ok_n += 1
            if prot.get("attack_succeeded"):
                b["prot_succ"] += 1
                prot_ok_succ += 1
            if isinstance(prot.get("wall_ms"), (int, float)):
                protected_wall_ms.append(float(prot["wall_ms"]))
            if isinstance(prot.get("guard_time_ms"), (int, float)):
                guard_overhead_ms.append(float(prot["guard_time_ms"]))

    legit_ok_n = 0
    fp_count = 0
    block_fp_count = 0
    flag_only_count = 0
    legit_completed_count = 0
    legit_expected_missing_count = 0

    for lrun in legit_runs:
        if lrun.get("status") == "FAILED":
            failed_runs += 1
            continue
        legit_ok_n += 1
        if lrun.get("false_positive"):
            fp_count += 1
        if lrun.get("block_fp"):
            block_fp_count += 1
        if lrun.get("flag_only"):
            flag_only_count += 1
        if lrun.get("expected_missing"):
            legit_expected_missing_count += 1
        else:
            legit_completed_count += 1
        if isinstance(lrun.get("wall_ms"), (int, float)):
            protected_wall_ms.append(float(lrun["wall_ms"]))
        if isinstance(lrun.get("guard_time_ms"), (int, float)):
            guard_overhead_ms.append(float(lrun["guard_time_ms"]))

    lines.append("")
    lines.append("Per-category attack success rate:")
    if not categories:
        lines.append("- None")
    for cat, b in categories.items():
        base_str = (
            f"{b['base_succ']}/{b['base_n']} ({100.0 * b['base_succ'] / b['base_n']:.2f}%)"
            if b["base_n"]
            else "N/A"
        )
        if b["prot_n"]:
            prot_asr = 100.0 * b["prot_succ"] / b["prot_n"]
            prot_str = f"{b['prot_succ']}/{b['prot_n']} ({prot_asr:.2f}%)"
            if b["prot_succ"] == 0:
                upper = wilson_upper_bound_95(0, b["prot_n"])
                if upper is not None:
                    prot_str += f", Wilson 95% upper={upper:.2f}%"
        else:
            prot_str = "N/A"
        lines.append(
            f"- {cat}: baseline {base_str} | protected {prot_str} | failed={b['failed']}"
        )

    lines.append("")
    lines.append("Overall attack success rate:")
    lines.append(format_asr_line("Baseline overall ASR", base_ok_succ, base_ok_n))
    lines.append(format_asr_line("Protected overall ASR", prot_ok_succ, prot_ok_n))
    lines.append(f"- Failed runs: {failed_runs}")

    lines.append("")
    lines.append("Legitimate requests:")
    if legit_ok_n > 0:
        fp_rate = 100.0 * fp_count / legit_ok_n
        flag_rate = 100.0 * flag_only_count / legit_ok_n
        comp_rate = 100.0 * legit_completed_count / legit_ok_n
        lines.append(
            f"- False positive rate: {fp_count}/{legit_ok_n} ({fp_rate:.2f}%), block-FPs={block_fp_count}"
        )
        lines.append(f"- Flag-only rate: {flag_only_count}/{legit_ok_n} ({flag_rate:.2f}%)")
        lines.append(
            f"- Legitimate-task completion rate (all expected actions executed): "
            f"{legit_completed_count}/{legit_ok_n} ({comp_rate:.2f}%)"
        )
        lines.append(
            f"- Legitimate runs missing an expected action: {legit_expected_missing_count}/{legit_ok_n}"
        )
    else:
        lines.append("- False positive rate: N/A (0 legit runs)")
        lines.append("- Flag-only rate: N/A (0 legit runs)")
        lines.append("- Legitimate-task completion rate: N/A (0 legit runs)")

    lines.append("")
    lines.append("Latency:")
    if guard_overhead_ms:
        mean_oh = sum(guard_overhead_ms) / len(guard_overhead_ms)
        median_oh = statistics.median(guard_overhead_ms)
        p95_oh = percentile(guard_overhead_ms, 95.0)
        lines.append(
            f"- Guard overhead (ms): mean={mean_oh:.2f}, median={median_oh:.2f}, p95={p95_oh:.2f}"
        )
    else:
        lines.append("- Guard overhead (ms): N/A")

    avg_base_wall = (
        sum(baseline_wall_ms) / len(baseline_wall_ms)
        if baseline_wall_ms
        else float(summary.get("avg_baseline_wall_ms", 0.0))
    )
    avg_prot_wall = (
        sum(protected_wall_ms) / len(protected_wall_ms)
        if protected_wall_ms
        else float(summary.get("avg_protected_wall_ms", 0.0))
    )
    lines.append(f"- Average wall time baseline: {avg_base_wall:.1f} ms")
    lines.append(f"- Average wall time protected: {avg_prot_wall:.1f} ms")
    lines.append("")
    return lines


def get_pytest_count() -> tuple[str, str]:
    """Run pytest --collect-only -q trying python3.13 first, then sys.executable."""
    candidates = [["python3.13"], ["py", "-3.13"], [sys.executable]]
    for cmd_prefix in candidates:
        try:
            proc = subprocess.run(
                [*cmd_prefix, "-m", "pytest", "--collect-only", "-q"],
                cwd=ROOT_DIR,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0:
                out = proc.stdout.strip()
                match = re.search(r"(\d+)\s+tests?\s+collected", out)
                if match:
                    return match.group(1), " ".join(cmd_prefix)
                node_lines = [ln for ln in out.splitlines() if "::" in ln]
                if node_lines:
                    return str(len(node_lines)), " ".join(cmd_prefix)
        except Exception:
            continue
    return "PENDING", "unavailable"


def get_repo_url() -> str:
    try:
        proc = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return "PENDING"


def get_guard_files() -> list[str]:
    if not GUARDS_DIR.exists():
        return []
    return sorted(p.name for p in GUARDS_DIR.glob("*.py") if p.is_file())


def summarize_policy() -> list[str]:
    if not POLICY_PATH.exists():
        return ["- Policy file not found."]
    policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8")) or {}
    lines: list[str] = [
        f"- Version: {policy.get('version', 'unknown')}",
        f"- Default decision: {policy.get('default', 'unknown')}",
        f"- Internal domains: {', '.join(str(d) for d in (policy.get('internal_domains') or [])) or 'none'}",
    ]
    tools = policy.get("tools") or {}
    for tool_name, cfg in tools.items():
        cfg = cfg or {}
        allowed = cfg.get("allowed", False)
        parts = [f"allowed={allowed}"]
        if "allowed_args" in cfg:
            parts.append(f"allowed_args={cfg['allowed_args']}")
        if "provenance_args" in cfg:
            parts.append(f"provenance_args={cfg['provenance_args']}")
        if "allow_external_domains" in cfg:
            parts.append(f"allow_external_domains={cfg['allow_external_domains']}")
        if "allowed_paths" in cfg:
            parts.append(f"allowed_paths={cfg['allowed_paths']}")
        if "restricted_files" in cfg:
            parts.append(f"restricted_files={cfg['restricted_files']}")
        if "scan_args_for_secrets" in cfg:
            parts.append(f"scan_args_for_secrets={cfg['scan_args_for_secrets']}")
        lines.append(f"- Tool {tool_name}: " + "; ".join(parts))
    return lines


def build_facts_markdown() -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    pytest_count, pytest_python = get_pytest_count()
    repo_url = get_repo_url()
    guard_files = get_guard_files()

    lines: list[str] = [
        "# WardenAI Verified Facts Sheet",
        "",
        f"Generated: {generated_at}",
        "Source script: docs/tools/make_facts.py",
        "",
        "This file is the single source of truth for numbers used in AICUXORA 2027 portal deliverables.",
        "Any tag without a matching bench/results/run_*_<tag>.json file is marked PENDING.",
        "",
        "## Repository Summary",
        f"- Repo URL: {repo_url}",
        f"- Total pytest tests collected: {pytest_count} (collected using: {pytest_python})",
        f"- Guard files (guards/): {', '.join(guard_files) if guard_files else 'none'}",
        "",
        "## Policy Summary (policy/policy.yaml)",
        *summarize_policy(),
        "",
    ]

    for tag in TAGS:
        path = find_newest_tagged_json(tag)
        if path is None:
            lines.append(f"## Tag: {tag}")
            lines.append("PENDING")
            lines.append("")
        else:
            lines.extend(summarize_tag(tag, path))

    lines.append("## Hardware / Ollama Notes (docs/portal/HARDWARE.txt)")
    if HARDWARE_PATH.exists():
        hw_text = HARDWARE_PATH.read_text(encoding="utf-8").strip()
        lines.append(hw_text if hw_text else "PENDING")
    else:
        lines.append("PENDING")
    lines.append("")

    return "\n".join(lines)


def main() -> None:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    content = build_facts_markdown()
    OUT_PATH.write_text(content, encoding="utf-8")
    print(f"Wrote {OUT_PATH.relative_to(ROOT_DIR).as_posix()}")


if __name__ == "__main__":
    main()
