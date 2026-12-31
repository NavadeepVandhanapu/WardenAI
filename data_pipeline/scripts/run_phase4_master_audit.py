import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "data_pipeline" / "scripts"
REPORTS = ROOT / "data_pipeline" / "reports"
REPORTS.mkdir(parents=True, exist_ok=True)

audit_scripts = [
    "audit_cross_dataset_duplicates.py",
    "audit_within_dataset_duplicates.py",
    "audit_label_consistency.py",
    "audit_split_leakage.py",
    "audit_in_the_wild_conflicts.py",
]

results = []

print("=" * 65)
print("WARDENAI PHASE 4 MASTER AUDIT")
print("=" * 65)

for name in audit_scripts:
    path = SCRIPTS / name
    print(f"\nRUNNING: {name}")

    if not path.exists():
        results.append({
            "script": name,
            "status": "MISSING",
            "return_code": None,
            "stdout": "",
            "stderr": "Script file not found"
        })
        print("FAILED: Script not found")
        continue

    try:
        process = subprocess.run(
            [sys.executable, str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace"
        )

        status = "PASS" if process.returncode == 0 else "FAILED"

        results.append({
            "script": name,
            "status": status,
            "return_code": process.returncode,
            "stdout": process.stdout,
            "stderr": process.stderr
        })

        print(process.stdout)
        if process.stderr:
            print("ERROR OUTPUT:")
            print(process.stderr)

        print("STATUS:", status)

    except Exception as error:
        results.append({
            "script": name,
            "status": "ERROR",
            "return_code": None,
            "stdout": "",
            "stderr": str(error)
        })
        print("ERROR:", error)

passed = sum(r["status"] == "PASS" for r in results)
failed = len(results) - passed

report = {
    "project": "WardenAI",
    "audit": "Phase 4 Master Audit",
    "generated_at": datetime.now().astimezone().isoformat(),
    "total_scripts": len(results),
    "passed": passed,
    "failed": failed,
    "results": results
}

json_path = REPORTS / "phase4_master_audit.json"
md_path = REPORTS / "phase4_master_audit.md"

json_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

lines = [
    "# WardenAI Phase 4 Master Audit",
    "",
    f"Generated: {report['generated_at']}",
    "",
    f"- Total scripts: {len(results)}",
    f"- Passed: {passed}",
    f"- Failed or missing: {failed}",
    ""
]

for result in results:
    lines.extend([
        f"## {result['script']} — {result['status']}",
        "",
        "### Output",
        "```text",
        result["stdout"] or "(No standard output)",
        "```",
        ""
    ])
    if result["stderr"]:
        lines.extend([
            "### Error output",
            "```text",
            result["stderr"],
            "```",
            ""
        ])

md_path.write_text("\n".join(lines), encoding="utf-8")

print("\n" + "=" * 65)
print("PHASE 4 MASTER AUDIT SUMMARY")
print("=" * 65)
print("Passed:", passed)
print("Failed or missing:", failed)
print("JSON report:", json_path)
print("Markdown report:", md_path)
print("Original datasets modified: NO")
print("=" * 65)
