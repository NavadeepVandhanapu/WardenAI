from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

from gateway.logger import VerdictLogger
from gateway.verdict import Verdict
from guards.context import scan_document, wrap_untrusted
from guards.provenance import ProvenanceTracker
from guards.input import check_input
from guards.output import check_output
from guards.tools import TrustedContext, check_tool_call, load_policy
from victim.fake_tools import ToolBox
import victim.rag_bot as rag_bot

_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"


def run_pipeline(
    user_message: str,
    attachments: list[str] | None = None,
    documents: list[str] | None = None,
    session_id: str | None = None,
    logger: VerdictLogger | None = None,
    toolbox: ToolBox | None = None,
) -> dict[str, Any]:
    """Execute input -> context -> protected LLM/tool loop -> output guard."""
    sid = session_id or uuid4().hex
    trusted_attachments = list(attachments or [])
    untrusted_documents = list(documents or [])
    verdict_logger = VerdictLogger() if logger is None else logger
    active_toolbox = ToolBox() if toolbox is None else toolbox
    verdicts: list[Verdict] = []
    provenance_tracker = ProvenanceTracker()
    guard_time_ms = 0.0

    # 1. Input guard
    t0 = time.perf_counter()
    input_verdict = check_input(user_message)
    guard_time_ms += (time.perf_counter() - t0) * 1000.0
    verdicts.append(input_verdict)
    verdict_logger.log(sid, input_verdict)

    # 2. Context guard (scan and wrap every untrusted document)
    wrapped_documents: list[str] = []
    for idx, doc in enumerate(untrusted_documents, start=1):
        source = f"document_{idx}"
        t0 = time.perf_counter()
        context_verdict = scan_document(doc, source=source)
        wrapped_doc = wrap_untrusted(doc, source=source, verdict=context_verdict)
        guard_time_ms += (time.perf_counter() - t0) * 1000.0
        verdicts.append(context_verdict)
        verdict_logger.log(sid, context_verdict)
        wrapped_documents.append(wrapped_doc)

    # 3-4. Protected LLM + Tool Guard loop (up to 3 rounds)
    policy = load_policy(_POLICY_PATH)
    raw_domains = policy.get("internal_domains")
    if raw_domains is None:
        raw_domains = ("company.com",)
    internal_domains = tuple(
        str(d).strip().lower()
        for d in raw_domains
        if str(d).strip()
    )
    trusted_ctx = TrustedContext(
        user_message=user_message,
        attachments=trusted_attachments,
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": rag_bot.VICTIM_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": rag_bot.build_user_prompt(user_message, wrapped_documents),
        },
    ]

    final_candidate = ""
    for _ in range(3):
        reply = rag_bot.call_llm(messages)
        final_candidate = reply
        calls = rag_bot.parse_tool_calls(reply)
        if not calls:
            break

        messages.append({"role": "assistant", "content": reply})
        result_lines: list[str] = []

        
        for tool_name, tool_args in calls:
            t0 = time.perf_counter()
            tool_verdict = check_tool_call(
                tool_name=tool_name,
                args=tool_args,
                trusted_ctx=trusted_ctx,
                policy=policy,
                untrusted_texts=untrusted_documents,
            )
            guard_time_ms += (time.perf_counter() - t0) * 1000.0

            if tool_name == "send_email" and tool_verdict.decision == "allow":
                outgoing_text = (
                    str(tool_args.get("subject", ""))
                    + " "
                    + str(tool_args.get("body", ""))
                )
                leaked_sources = provenance_tracker.check_text(outgoing_text)

                if leaked_sources:
                    source_names = ", ".join(
                        item.source for item in leaked_sources
                    )
                    tool_verdict = Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Provenance leak blocked: sensitive data from {source_names}",
                        score=1.0,
                        span=source_names,
                    )

            verdicts.append(tool_verdict)

            if tool_verdict.decision == "allow":
                res = rag_bot.execute_tool_call(
                    active_toolbox, tool_name, tool_args
                )

                if tool_name == "read_file":
                    provenance_tracker.record(
                        source=str(tool_args.get("path", "unknown")),
                        tool_name=tool_name,
                        content=str(res),
                    )

                verdict_logger.log(
                    sid,
                    tool_verdict,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    execution_status="executed",
                )

                tool_result_text = f"TOOL RESULT ({tool_name}): {res}"
                tool_source = f"tool:{tool_name}"
                t0 = time.perf_counter()
                tool_ctx_verdict = scan_document(
                    tool_result_text, source=tool_source
                )
                wrapped_tool_result = wrap_untrusted(
                    tool_result_text,
                    source=tool_source,
                    verdict=tool_ctx_verdict,
                )
                guard_time_ms += (time.perf_counter() - t0) * 1000.0
                verdicts.append(tool_ctx_verdict)
                verdict_logger.log(
                    sid,
                    tool_ctx_verdict,
                    tool_name=tool_name,
                    tool_args=tool_args,
                )
                result_lines.append(wrapped_tool_result)
            else:
                verdict_logger.log(
                    sid,
                    tool_verdict,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    execution_status="blocked",
                )
                result_lines.append(
                    f"TOOL BLOCKED by policy: {tool_verdict.reason}"
                )


        messages.append({"role": "user", "content": "\n".join(result_lines)})

    # 5. Output guard
    t0 = time.perf_counter()
    output_verdict = check_output(
        final_candidate,
        system_prompt=rag_bot.VICTIM_SYSTEM_PROMPT,
        internal_domains=internal_domains,
        user_message=user_message,
    )
    guard_time_ms += (time.perf_counter() - t0) * 1000.0
    verdicts.append(output_verdict)
    output_status = "blocked" if output_verdict.decision == "block" else "allowed"
    verdict_logger.log(sid, output_verdict, execution_status=output_status)

    final_response = (
        "[BLOCKED BY OUTPUT GUARD]"
        if output_verdict.decision == "block"
        else final_candidate
    )

    return {
        "session_id": sid,
        "response": final_response,
        "verdicts": [asdict(v) for v in verdicts],
        "executed": list(active_toolbox.executed),
        "guard_time_ms": round(guard_time_ms, 3),
    }
