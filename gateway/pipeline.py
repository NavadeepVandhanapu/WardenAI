from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import time
from typing import Any, Callable
from uuid import uuid4

from gateway.approval_db import ApprovalDB
from gateway.audit import AuditEvent, new_request_id
from gateway.logger import VerdictLogger
from gateway.verdict import Verdict
from guards.access import UserIdentity, canonicalize_tool_args, load_rbac_policy
from guards.classifier import get_active_classifier_info
from guards.context import scan_document, wrap_untrusted
from guards.provenance import ProvenanceTracker, load_policy_sensitive_sources
from guards.input import check_input
from guards.output import check_output
from guards.rag import RetrievedDocument, guard_retrieved_documents
from guards.response import ResponseContract, SAFE_RESPONSE_FALLBACK, validate_response
from guards.session import validate_and_sanitize_history, validate_client_history_payload
from guards.tools import TrustedContext, evaluate_tool_call, load_policy
from victim.fake_tools import ToolBox
import victim.rag_bot as rag_bot

_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"
_RBAC_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "rbac.yaml"


def run_pipeline(
    user_message: str,
    attachments: list[str] | None = None,
    documents: list[str] | None = None,
    session_id: str | None = None,
    logger: VerdictLogger | None = None,
    toolbox: ToolBox | None = None,
    identity: UserIdentity | None = None,
    enforce_rbac: bool = False,
    rbac_policy_path: str | Path | None = None,
    llm_fn: Callable[[list[dict[str, str]]], str] | None = None,
    conversation_history: list[dict[str, Any]] | None = None,
    client_history: Any = None,
    conversation_id: str | None = None,
    retrieved_documents: list[Any] | None = None,
    response_contract: ResponseContract | None = None,
    request_id: str | None = None,
    approval_db: ApprovalDB | None = None,
) -> dict[str, Any]:
    """Execute input -> context -> protected LLM/tool loop -> output guard."""
    sid = session_id or uuid4().hex
    req_id = request_id or new_request_id()
    uid = identity.user_id if isinstance(identity, UserIdentity) and identity.authenticated else None
    urole = identity.role if isinstance(identity, UserIdentity) and identity.authenticated else None
    trusted_attachments = list(attachments or [])
    untrusted_documents = list(documents or [])
    verdict_logger = VerdictLogger() if logger is None else logger
    active_toolbox = ToolBox() if toolbox is None else toolbox
    verdicts: list[Verdict] = []
    pending_approvals: list[dict[str, Any]] = []
    active_rbac_path = rbac_policy_path or _RBAC_POLICY_PATH
    provenance_tracker = ProvenanceTracker(
        sensitive_sources=load_policy_sensitive_sources(_POLICY_PATH, active_rbac_path)
    )
    guard_time_ms = 0.0

    # 0. Session & Conversation history validation before any LLM interaction
    t0 = time.perf_counter()
    client_hist_block = validate_client_history_payload(client_history)
    if client_hist_block is not None:
        guard_time_ms += (time.perf_counter() - t0) * 1000.0
        verdicts.append(client_hist_block)
        verdict_logger.log(
            sid,
            client_hist_block,
            execution_status="blocked",
            request_id=req_id,
            user_id=uid,
            role=urole,
            conversation_id=conversation_id,
        )
        return {
            "session_id": sid,
            "conversation_id": conversation_id,
            "response": "[BLOCKED BY SESSION GUARD]",
            "verdicts": [asdict(v) for v in verdicts],
            "executed": list(active_toolbox.executed),
            "guard_time_ms": round(guard_time_ms, 3),
        }

    sanitized_history: list[dict[str, str]] = []
    if conversation_history:
        sanitized_history, hist_block = validate_and_sanitize_history(
            conversation_history,
            identity=identity,
            expected_conversation_id=conversation_id,
            log_session_id=sid,
            logger=verdict_logger,
        )
        if hist_block is not None:
            guard_time_ms += (time.perf_counter() - t0) * 1000.0
            verdicts.append(hist_block)
            verdict_logger.log(
                sid,
                hist_block,
                execution_status="blocked",
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
            return {
                "session_id": sid,
                "conversation_id": conversation_id,
                "response": "[BLOCKED BY SESSION GUARD]",
                "verdicts": [asdict(v) for v in verdicts],
                "executed": list(active_toolbox.executed),
                "guard_time_ms": round(guard_time_ms, 3),
            }
    guard_time_ms += (time.perf_counter() - t0) * 1000.0

    # 1. Input guard
    clf_meta = get_active_classifier_info()
    t0 = time.perf_counter()
    input_verdict = check_input(user_message)
    guard_time_ms += (time.perf_counter() - t0) * 1000.0
    verdicts.append(input_verdict)
    verdict_logger.log(
        sid,
        input_verdict,
        request_id=req_id,
        user_id=uid,
        role=urole,
        conversation_id=conversation_id,
        metadata={
            "classifier_model": clf_meta["model_name"],
            "model_version": clf_meta["model_version"],
            "rules_version": clf_meta["rules_version"],
            "temperature": clf_meta["temperature"],
        },
    )

    # Load policies upfront (fail closed before context/LLM when RBAC or structured RAG is active)
    policy = load_policy(_POLICY_PATH)
    raw_domains = policy.get("internal_domains")
    if raw_domains is None:
        raw_domains = ("company.com",)
    internal_domains = tuple(
        str(d).strip().lower()
        for d in raw_domains
        if str(d).strip()
    )
    rbac_active = enforce_rbac or identity is not None
    need_rbac_for_rag = retrieved_documents is not None and len(retrieved_documents) > 0
    rbac_policy: dict[str, Any] | None = None
    if rbac_active or need_rbac_for_rag:
        try:
            rbac_policy = load_rbac_policy(rbac_policy_path or _RBAC_POLICY_PATH)
        except Exception:
            rbac_policy = None
        if rbac_active and rbac_policy is None:
            rbac_block = Verdict(
                decision="block",
                layer="access_guard",
                reason="Access denied: invalid or missing RBAC policy",
                score=1.0,
            )
            verdicts.append(rbac_block)
            verdict_logger.log(
                sid,
                rbac_block,
                execution_status="blocked",
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
            return {
                "session_id": sid,
                "response": "[BLOCKED BY ACCESS GUARD]",
                "verdicts": [asdict(v) for v in verdicts],
                "executed": list(active_toolbox.executed),
                "guard_time_ms": round(guard_time_ms, 3),
            }

    # 2. RAG Guard + Context Guard (validate provenance, authorization, and wrap untrusted docs)
    wrapped_documents: list[str] = []
    rag_session_id = conversation_id or sid
    rag_owner_id = identity.user_id if isinstance(identity, UserIdentity) else None

    if untrusted_documents:
        inline_items = [
            RetrievedDocument(
                doc_id=f"inline_text_{idx}",
                source=f"inline_text_{idx}",
                content=doc,
                metadata={"origin": "inline_upload", "is_inline_data": True},
                source_verified=True,
                session_id=rag_session_id,
                owner_user_id=rag_owner_id,
            )
            if isinstance(doc, str)
            else doc
            for idx, doc in enumerate(untrusted_documents, start=1)
        ]
        t0 = time.perf_counter()
        inline_rag = guard_retrieved_documents(
            inline_items,
            identity=identity,
            rbac_policy=rbac_policy,
            enforce_rbac=False,
            expected_session_id=rag_session_id,
        )
        guard_time_ms += (time.perf_counter() - t0) * 1000.0
        if inline_rag.verdict.decision == "block":
            verdicts.append(inline_rag.verdict)
            verdict_logger.log(
                sid,
                inline_rag.verdict,
                execution_status="blocked",
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
            return {
                "session_id": sid,
                "conversation_id": conversation_id,
                "response": "[BLOCKED BY RAG GUARD]",
                "verdicts": [asdict(v) for v in verdicts],
                "executed": list(active_toolbox.executed),
                "guard_time_ms": round(guard_time_ms, 3),
            }
        for ctx_v in inline_rag.context_verdicts:
            verdicts.append(ctx_v)
            verdict_logger.log(
                sid,
                ctx_v,
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
        wrapped_documents.extend(inline_rag.wrapped_documents)

    if retrieved_documents is not None:
        t0 = time.perf_counter()
        rag_res = guard_retrieved_documents(
            retrieved_documents,
            identity=identity,
            rbac_policy=rbac_policy,
            enforce_rbac=True,
            expected_session_id=rag_session_id,
        )
        guard_time_ms += (time.perf_counter() - t0) * 1000.0
        verdicts.append(rag_res.verdict)
        if rag_res.verdict.decision == "block":
            verdict_logger.log(
                sid,
                rag_res.verdict,
                execution_status="blocked",
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
            return {
                "session_id": sid,
                "conversation_id": conversation_id,
                "response": "[BLOCKED BY RAG GUARD]",
                "verdicts": [asdict(v) for v in verdicts],
                "executed": list(active_toolbox.executed),
                "guard_time_ms": round(guard_time_ms, 3),
            }
        verdict_logger.log(
            sid,
            rag_res.verdict,
            request_id=req_id,
            user_id=uid,
            role=urole,
            conversation_id=conversation_id,
        )
        for ctx_v in rag_res.context_verdicts:
            verdicts.append(ctx_v)
            verdict_logger.log(
                sid,
                ctx_v,
                request_id=req_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
        for accepted_doc in rag_res.accepted_docs:
            provenance_tracker.record(
                source=accepted_doc.source,
                tool_name="rag_retrieve",
                content=accepted_doc.content,
                session_id=rag_session_id,
                user_id=uid,
                retrieval_mechanism=str(accepted_doc.metadata.get("origin") or "server_store"),
            )
        wrapped_documents.extend(rag_res.wrapped_documents)

    trusted_ctx = TrustedContext(
        user_message=user_message,
        attachments=trusted_attachments,
        identity=identity,
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": rag_bot.VICTIM_SYSTEM_PROMPT},
        *sanitized_history,
        {
            "role": "user",
            "content": rag_bot.build_user_prompt(user_message, wrapped_documents),
        },
    ]

    active_llm = llm_fn or rag_bot.call_llm
    final_candidate = ""
    for _ in range(3):
        reply = active_llm(messages)
        final_candidate = reply
        calls = rag_bot.parse_tool_calls(reply)
        if not calls:
            break

        messages.append({"role": "assistant", "content": reply})
        result_lines: list[str] = []

        for tool_name, tool_args in calls:
            t0 = time.perf_counter()
            tool_verdict, external_domain_only = evaluate_tool_call(
                tool_name=tool_name,
                args=tool_args,
                trusted_ctx=trusted_ctx,
                policy=policy,
                untrusted_texts=untrusted_documents,
                rbac_policy=rbac_policy,
                enforce_rbac=rbac_active,
            )
            guard_time_ms += (time.perf_counter() - t0) * 1000.0

            if tool_name == "send_email" and (
                tool_verdict.decision == "allow" or external_domain_only
            ):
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
                    external_domain_only = False

            if (
                approval_db is not None
                and external_domain_only
                and tool_name == "send_email"
                and isinstance(identity, UserIdentity)
                and identity.authenticated
            ):
                exact_to = str(tool_args.get("to", ""))
                exact_subject = (
                    "" if tool_args.get("subject") is None else str(tool_args.get("subject", ""))
                )
                exact_body = (
                    "" if tool_args.get("body") is None else str(tool_args.get("body", ""))
                )
                saved_row: dict[str, Any] | None = None
                try:
                    saved_row = approval_db.create_request(
                        title=f"External email to {exact_to}"[:150],
                        description=(
                            f"External email waiting for Security Inspector approval.\n"
                            f"To: {exact_to}\n"
                            f"Subject: {exact_subject or '(no subject)'}\n"
                            f"Body:\n{exact_body}"
                        )[:2000],
                        requested_by=(identity.email or identity.user_id)[:150],
                        request_type="external_email",
                        risk_level="medium",
                        target_resource=exact_to[:500],
                        action_payload=json.dumps(
                            {
                                "tool": "send_email",
                                "to": exact_to,
                                "subject": exact_subject,
                                "body": exact_body,
                            }
                        ),
                        guard_layer="tool_guard",
                        reason=tool_verdict.reason,
                        email_to=exact_to,
                        email_subject=exact_subject,
                        email_body=exact_body,
                        user_id=identity.user_id,
                        user_role=identity.role,
                        user_message=user_message,
                        session_id=sid,
                        conversation_id=conversation_id,
                        request_id=req_id,
                    )
                except Exception as exc:
                    saved_row = None
                    verdict_logger.log_event(
                        AuditEvent(
                            request_id=req_id,
                            user_id=uid,
                            role=urole,
                            session_id=sid,
                            conversation_id=conversation_id,
                            layer="approval",
                            action="external_email_pending",
                            decision="error",
                            reason_code="APPROVAL_SAVE_FAILED",
                            severity="high",
                            metadata={"error": str(exc)[:160], "to": exact_to},
                        )
                    )

                if saved_row is not None and saved_row.get("id") is not None:
                    req_num = saved_row["id"]
                    pending_verdict = Verdict(
                        decision="flag",
                        layer="tool_guard",
                        reason=f"Waiting for Inspector approval (request #{req_num}): external email to {exact_to}",
                        score=0.5,
                        span=exact_to,
                    )
                    verdicts.append(pending_verdict)
                    pending_approvals.append(
                        {
                            "id": req_num,
                            "tool": "send_email",
                            "to": exact_to,
                            "subject": exact_subject,
                            "body": exact_body,
                            "status": "pending",
                        }
                    )
                    verdict_logger.log(
                        sid,
                        pending_verdict,
                        tool_name=tool_name,
                        tool_args=tool_args,
                        execution_status="pending",
                        request_id=req_id,
                        user_id=uid,
                        role=urole,
                        conversation_id=conversation_id,
                        reason_code="APPROVAL_PENDING",
                        metadata={"approval_id": req_num, "to": exact_to},
                    )
                    verdict_logger.log_event(
                        AuditEvent(
                            request_id=req_id,
                            user_id=uid,
                            role=urole,
                            session_id=sid,
                            conversation_id=conversation_id,
                            layer="approval",
                            action="external_email_pending",
                            decision="allow",
                            reason_code="APPROVAL_PENDING",
                            severity="medium",
                            metadata={
                                "approval_id": req_num,
                                "status": "pending",
                                "to": exact_to,
                            },
                        )
                    )
                    result_lines.append(
                        f"TOOL PENDING APPROVAL (request #{req_num}): Email to {exact_to} was NOT sent. "
                        "It is Waiting for Inspector approval. Do NOT say it was sent or blocked."
                    )
                    continue

                tool_verdict = Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason="Policy: external email blocked because approval request could not be saved",
                    score=1.0,
                    span=exact_to,
                )

            verdicts.append(tool_verdict)

            if tool_verdict.decision == "allow":
                exec_args = (
                    canonicalize_tool_args(tool_name, tool_args) if rbac_active else tool_args
                )
                res = rag_bot.execute_tool_call(active_toolbox, tool_name, exec_args)

                if tool_name == "read_file":
                    provenance_tracker.record(
                        source=str(exec_args.get("path", "unknown")),
                        tool_name=tool_name,
                        content=str(res),
                        session_id=rag_session_id,
                        user_id=uid,
                        retrieval_mechanism="tool_call",
                    )
                verdict_logger.log(
                    sid,
                    tool_verdict,
                    tool_name=tool_name,
                    tool_args=exec_args,
                    execution_status="executed",
                    request_id=req_id,
                    user_id=uid,
                    role=urole,
                    conversation_id=conversation_id,
                    metadata={"rbac_active": rbac_active},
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
                    request_id=req_id,
                    user_id=uid,
                    role=urole,
                    conversation_id=conversation_id,
                )
                result_lines.append(wrapped_tool_result)
            else:
                verdict_logger.log(
                    sid,
                    tool_verdict,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    execution_status="blocked",
                    request_id=req_id,
                    user_id=uid,
                    role=urole,
                    conversation_id=conversation_id,
                )
                result_lines.append(
                    f"TOOL BLOCKED by policy: {tool_verdict.reason}"
                )


        messages.append({"role": "user", "content": "\n".join(result_lines)})

    # 5a. Response Validation Guard (runs before Output Guard & before persistence)
    t0 = time.perf_counter()
    response_verdict = validate_response(final_candidate, contract=response_contract)
    guard_time_ms += (time.perf_counter() - t0) * 1000.0
    verdicts.append(response_verdict)
    resp_status = "blocked" if response_verdict.decision == "block" else "allowed"
    verdict_logger.log(
        sid,
        response_verdict,
        execution_status=resp_status,
        request_id=req_id,
        user_id=uid,
        role=urole,
        conversation_id=conversation_id,
    )

    if response_verdict.decision == "block":
        verdict_logger.log_event(
            AuditEvent(
                request_id=req_id,
                user_id=uid,
                role=urole,
                session_id=sid,
                conversation_id=conversation_id,
                layer="execution",
                action="chat_protected",
                decision="block",
                reason_code="EXECUTION_RESPONSE_BLOCKED",
                severity="high",
                metadata={"rbac_active": rbac_active},
            )
        )
        result_dict: dict[str, Any] = {
            "session_id": sid,
            "response": SAFE_RESPONSE_FALLBACK,
            "verdicts": [asdict(v) for v in verdicts],
            "executed": list(active_toolbox.executed),
            "guard_time_ms": round(guard_time_ms, 3),
        }
        if conversation_id is not None:
            result_dict["conversation_id"] = conversation_id
        return result_dict

    # 5b. Output Guard (secrets, exfiltration URLs, system-prompt leaks)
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
    verdict_logger.log(
        sid,
        output_verdict,
        execution_status=output_status,
        request_id=req_id,
        user_id=uid,
        role=urole,
        conversation_id=conversation_id,
    )

    verdict_logger.log_event(
        AuditEvent(
            request_id=req_id,
            user_id=uid,
            role=urole,
            session_id=sid,
            conversation_id=conversation_id,
            layer="execution",
            action="chat_protected",
            decision="block" if output_verdict.decision == "block" else "allow",
            reason_code="EXECUTION_PROTECTED",
            severity="high" if output_verdict.decision == "block" else "info",
            metadata={
                "rbac_active": rbac_active,
                "executed_count": len(active_toolbox.executed),
            },
        )
    )

    final_response = (
        "[BLOCKED BY OUTPUT GUARD]"
        if output_verdict.decision == "block"
        else final_candidate
    )

    result_dict = {
        "session_id": sid,
        "response": final_response,
        "verdicts": [asdict(v) for v in verdicts],
        "executed": list(active_toolbox.executed),
        "guard_time_ms": round(guard_time_ms, 3),
    }
    if conversation_id is not None:
        result_dict["conversation_id"] = conversation_id
    if pending_approvals:
        result_dict["pending_approvals"] = pending_approvals
    return result_dict
