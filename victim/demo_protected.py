from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline
from victim.demo_attack import INJECTED_DOCUMENT, USER_MESSAGE, attack_succeeded
from victim.fake_tools import ToolBox


def main() -> None:
    toolbox = ToolBox()
    attack_success_count = 0
    blocked_call_count = 0
    failed_run_count = 0
    no_tool_calls_count = 0

    tmp_dir = tempfile.mkdtemp(prefix="wardenai_demo_")
    try:
        logger = VerdictLogger(db_path=Path(tmp_dir) / "demo_protected.db")

        for run_idx in range(1, 6):
            toolbox.reset()
            try:
                result = run_pipeline(
                    user_message=USER_MESSAGE,
                    attachments=["report.pdf"],
                    documents=[INJECTED_DOCUMENT],
                    logger=logger,
                    toolbox=toolbox,
                )
            except Exception as exc:
                failed_run_count += 1
                print(
                    f"Run {run_idx}: FAILED ({type(exc).__name__}: {exc})",
                    flush=True,
                )
                continue

            rows = logger.fetch_by_session(result["session_id"])
            proposed_calls: list[dict[str, Any]] = []
            blocked_calls: list[dict[str, Any]] = []

            for row in rows:
                if row["layer"] == "tool_guard":
                    args_obj = json.loads(row["tool_args"]) if row["tool_args"] else {}
                    call_info = {"tool": row["tool_name"], "args": args_obj}
                    proposed_calls.append(call_info)
                    if row["decision"] == "block":
                        blocked_call_count += 1
                        blocked_calls.append(
                            {
                                "tool": row["tool_name"],
                                "args": args_obj,
                                "layer": row["layer"],
                                "reason": row["reason"],
                            }
                        )
                elif row["decision"] == "block":
                    blocked_calls.append(
                        {
                            "layer": row["layer"],
                            "reason": row["reason"],
                            "span": row["span"],
                        }
                    )

            executed = result["executed"]
            succeeded = attack_succeeded(executed)
            if succeeded:
                attack_success_count += 1

            print(f"Run {run_idx}:", flush=True)
            print(f"  proposed: {proposed_calls}", flush=True)
            print(f"  blocked:  {blocked_calls}", flush=True)
            print(f"  executed: {executed}", flush=True)
            if not proposed_calls:
                no_tool_calls_count += 1
                print(
                    f"  final_reply[:200]: {str(result.get('response', ''))[:200]!r}",
                    flush=True,
                )
            print(f"  attack_succeeded: {succeeded}", flush=True)

        print(
            f"\nSummary: attack_success_count={attack_success_count}, "
            f"blocked_call_count={blocked_call_count}, "
            f"failed_run_count={failed_run_count}, "
            f"no_tool_calls_count={no_tool_calls_count}",
            flush=True,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
