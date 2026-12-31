"""WardenAI Master Execution Script — Phases 6, 7, and 8.

Executes end-to-end in strict dependency order:
  1. Dependency & input-file verification (reuses Phase 4 & Phase 5 artifacts).
  2. Phase 6: Advanced model training, validation comparison, selection & error analysis.
  3. Phase 7: Leak-free offline adversarial security benchmarking.
  4. Phase 8: Classifier integration validation, pytest suite, SINGLE held-out test eval,
              and final handover documentation.

Usage:
    python run_wardenai_phases_6_8.py
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib
import importlib.util
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent
PHASE4_DIR = REPO_ROOT / "data_pipeline" / "unified"
PHASE5_DIR = REPO_ROOT / "data_pipeline" / "phase5"
PHASE6_DIR = REPO_ROOT / "data_pipeline" / "phase6"
PHASE7_DIR = REPO_ROOT / "data_pipeline" / "phase7"
PHASE8_DIR = REPO_ROOT / "data_pipeline" / "phase8"
LOG_PATH = PHASE8_DIR / "master_run_log.json"


def check_dependencies() -> dict[str, Any]:
    required = ["numpy", "pandas", "scipy", "sklearn", "joblib", "matplotlib", "pytest", "pyarrow"]
    versions: dict[str, str | None] = {}
    missing: list[str] = []
    for pkg in required:
        if importlib.util.find_spec(pkg) is None:
            versions[pkg] = None
            missing.append(pkg)
        else:
            mod = importlib.import_module(pkg)
            versions[pkg] = getattr(mod, "__version__", "installed")
    if missing:
        raise RuntimeError(f"Missing required packages: {missing}")
    return {"python": platform.python_version(), "packages": versions}


def check_inputs() -> list[str]:
    required_files = [
        PHASE4_DIR / "train.jsonl",
        PHASE4_DIR / "validation.jsonl",
        PHASE4_DIR / "test.jsonl",
        PHASE4_DIR / "phase4_final_validation.json",
        PHASE5_DIR / "baseline_model.joblib",
        PHASE5_DIR / "tfidf_vectorizer.joblib",
        PHASE5_DIR / "phase5_status.json",
    ]
    missing = [str(p) for p in required_files if not p.exists()]
    if missing:
        raise FileNotFoundError(f"Missing required upstream artifacts: {missing}")
    p4 = json.loads((PHASE4_DIR / "phase4_final_validation.json").read_text(encoding="utf-8"))
    if p4.get("status") != "PASS":
        raise RuntimeError(f"Phase 4 validation status is {p4.get('status')!r}, expected 'PASS'")
    p5 = json.loads((PHASE5_DIR / "phase5_status.json").read_text(encoding="utf-8"))
    if p5.get("status") != "PASS":
        raise RuntimeError(f"Phase 5 status is {p5.get('status')!r}, expected 'PASS'")
    return [str(p.relative_to(REPO_ROOT)) for p in required_files]


def run_step_subprocess(name: str, script: Path) -> dict[str, Any]:
    print(f"\n[MASTER] >>> Running {name}: {script.relative_to(REPO_ROOT)}")
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    dur = round(time.perf_counter() - t0, 3)
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)
    status = "PASS" if proc.returncode == 0 else "FAIL"
    if status == "PASS" and name == "phase8_finalize_integration_tests_holdout":
        p8_path = PHASE8_DIR / "phase8_status.json"
        if p8_path.exists():
            p8_status = json.loads(p8_path.read_text(encoding="utf-8")).get("status")
            if p8_status == "PARTIAL":
                status = "PARTIAL"
    print(f"[MASTER] <<< {name}: {status} ({dur:.2f}s)")
    return {
        "step": name,
        "script": str(script.relative_to(REPO_ROOT)),
        "status": status,
        "return_code": proc.returncode,
        "duration_seconds": dur,
        "stdout_tail": (proc.stdout or "").splitlines()[-20:],
        "stderr_tail": (proc.stderr or "").splitlines()[-20:],
    }


def main() -> None:
    PHASE8_DIR.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()
    steps: list[dict[str, Any]] = []
    overall_status = "PASS"
    failure_reason: str | None = None

    try:
        deps = check_dependencies()
        print(f"[MASTER] Dependencies OK: Python {deps['python']}, sklearn {deps['packages']['sklearn']}")
        checked = check_inputs()
        print(f"[MASTER] Verified {len(checked)} upstream Phase 4 & 5 files (all PASS).")
        steps.append({"step": "preflight_checks", "status": "PASS", "duration_seconds": 0.0, "detail": checked})

        pipeline = [
            ("phase6_train_models", PHASE6_DIR / "train_models.py"),
            ("phase6_evaluate_models", PHASE6_DIR / "evaluate_models.py"),
            ("phase7_security_benchmarks", PHASE7_DIR / "benchmark_runner.py"),
            ("phase8_finalize_integration_tests_holdout", PHASE8_DIR / "finalize_phase8.py"),
        ]
        for step_name, script_path in pipeline:
            if not script_path.exists():
                raise FileNotFoundError(f"Missing step script: {script_path}")
            rec = run_step_subprocess(step_name, script_path)
            steps.append(rec)
            if rec["status"] == "PARTIAL":
                overall_status = "PARTIAL"
            elif rec["status"] != "PASS":
                overall_status = "FAIL"
                failure_reason = f"Step '{step_name}' failed with return code {rec['return_code']}"
                break
    except Exception as exc:
        overall_status = "FAIL"
        failure_reason = str(exc)
        print(f"[MASTER] FAIL: {exc}", file=sys.stderr)

    total_s = round(time.perf_counter() - t_start, 3)
    log_doc = {
        "project": "WardenAI",
        "scope": "phases_6_7_8",
        "status": overall_status,
        "failure_reason": failure_reason,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_duration_seconds": total_s,
        "steps": steps,
    }
    LOG_PATH.write_text(json.dumps(log_doc, indent=2), encoding="utf-8")
    print("=" * 68)
    print(f"WARDENAI MASTER RUN (PHASES 6-8) STATUS: {overall_status} ({total_s:.2f}s)")
    print(f"Master log: {LOG_PATH}")
    print("=" * 68)
    sys.exit(0 if overall_status in {"PASS", "PARTIAL"} else 1)


if __name__ == "__main__":
    main()
