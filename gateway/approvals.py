
from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from gateway.approval_db import ApprovalDB
from gateway.audit import AuditEvent, new_request_id
from gateway.auth_db import AuthDB
from gateway.logger import VerdictLogger
from guards.access import UserIdentity, load_rbac_policy
from guards.tools import TrustedContext, evaluate_tool_call, load_policy
from victim.fake_tools import ToolBox

router = APIRouter(prefix="/api/approvals", tags=["Approvals"])

_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"
_RBAC_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "rbac.yaml"


class ApprovalReview(BaseModel):
    decision: str
    comment: str = Field(default="", max_length=1000)


def _extract_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip()


def _require_inspector(db: AuthDB, authorization: str | None) -> dict[str, Any]:
    token = _extract_token(authorization)
    user = db.get_user_by_token(token)
    if user is None:
        VerdictLogger().log_event(
            AuditEvent(
                layer="auth",
                action="approvals_auth",
                decision="block",
                reason_code="AUTH_TOKEN_INVALID",
                severity="medium",
            )
        )
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")
    if user["role"] != "inspector":
        VerdictLogger().log_event(
            AuditEvent(
                user_id=user["id"],
                role=user["role"],
                session_id=user["id"],
                layer="auth",
                action="approvals_inspector_auth",
                decision="block",
                reason_code="AUTH_INSPECTOR_REQUIRED",
                severity="high",
            )
        )
        raise HTTPException(status_code=403, detail="Security Inspector access required.")
    return user


def _send_approved_email(to: str, subject: str, body: str) -> str:
    """Simulated email delivery for an approved external email request."""
    return ToolBox().send_email(to=to, subject=subject, body=body)


@router.get("/")
def get_requests(
    status: str | None = None,
    request_type: str | None = None,
    authorization: str | None = Header(default=None),
):
    _require_inspector(AuthDB(), authorization)
    db = ApprovalDB()

    if status and status not in {"pending", "approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Invalid status")

    return {"requests": db.list_requests(status=status, request_type=request_type)}


@router.post("/{request_id}/review")
def review_request(
    request_id: int,
    review: ApprovalReview,
    authorization: str | None = Header(default=None),
):
    auth_db = AuthDB()
    inspector = _require_inspector(auth_db, authorization)
    reviewed_by = inspector["email"]
    decision = review.decision.strip().lower()
    if decision not in {"approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Decision must be approved or rejected")

    db = ApprovalDB()
    logger = VerdictLogger()
    existing = db.get_request(request_id)
    if existing is None or existing.get("status") != "pending":
        raise HTTPException(
            status_code=409,
            detail="Request not found or already reviewed",
        )

    audit_req_id = existing.get("request_id") or new_request_id()

    if decision == "rejected":
        result = db.review_request(
            request_id,
            decision="rejected",
            reviewed_by=reviewed_by,
            comment=review.comment,
        )
        if result is None:
            raise HTTPException(
                status_code=409,
                detail="Request not found or already reviewed",
            )
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_rejected",
                decision="block",
                reason_code="APPROVAL_REJECTED",
                severity="medium",
                metadata={
                    "approval_id": request_id,
                    "reviewed_by": reviewed_by,
                    "requested_by": existing.get("requested_by"),
                    "to": existing.get("email_to"),
                },
            )
        )
        return result

    # Approve path: only external_email requests can ever be approved to send.
    if existing.get("request_type") != "external_email":
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_recheck",
                decision="block",
                reason_code="APPROVAL_RECHECK_FAILED",
                severity="high",
                metadata={"approval_id": request_id, "reason": "unsupported request_type"},
            )
        )
        raise HTTPException(
            status_code=409,
            detail="Only external_email requests can be approved.",
        )

    email_to = existing.get("email_to")
    email_subject = "" if existing.get("email_subject") is None else str(existing.get("email_subject"))
    email_body = "" if existing.get("email_body") is None else str(existing.get("email_body"))
    if not isinstance(email_to, str) or not email_to.strip():
        raise HTTPException(status_code=409, detail="Missing stored recipient email.")

    requester = auth_db.get_user_by_id(existing.get("user_id"))
    if requester is None:
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_recheck",
                decision="block",
                reason_code="APPROVAL_RECHECK_FAILED",
                severity="high",
                metadata={"approval_id": request_id, "reason": "requester missing"},
            )
        )
        return JSONResponse(
            status_code=403,
            content={"detail": "Requester account no longer exists; email was not sent."},
        )

    if requester["role"] != "inspector" and requester["chat_denied"]:
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_recheck",
                decision="block",
                reason_code="APPROVAL_RECHECK_FAILED",
                severity="high",
                metadata={"approval_id": request_id, "reason": "requester suspended"},
            )
        )
        return JSONResponse(
            status_code=403,
            content={"detail": "Requester chat access is suspended; email was not sent."},
        )

    requester_identity = UserIdentity(
        user_id=requester["id"],
        role=requester["role"],
        email=requester["email"],
        dept=requester["dept"],
        authenticated=True,
    )
    policy = load_policy(_POLICY_PATH)
    rbac_policy = load_rbac_policy(_RBAC_POLICY_PATH)
    recheck_verdict, external_only = evaluate_tool_call(
        tool_name="send_email",
        args={"to": email_to, "subject": email_subject, "body": email_body},
        trusted_ctx=TrustedContext(
            user_message=existing.get("user_message") or "",
            identity=requester_identity,
        ),
        policy=policy,
        rbac_policy=rbac_policy,
        enforce_rbac=True,
    )
    if recheck_verdict.decision == "block" and not external_only:
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_recheck",
                decision="block",
                reason_code="APPROVAL_RECHECK_FAILED",
                severity="high",
                metadata={
                    "approval_id": request_id,
                    "reason": recheck_verdict.reason,
                    "to": email_to,
                },
            )
        )
        raise HTTPException(
            status_code=409,
            detail=f"Re-check failed; email was not sent: {recheck_verdict.reason}",
        )

    approved_row = db.review_request(
        request_id,
        decision="approved",
        reviewed_by=reviewed_by,
        comment=review.comment,
    )
    if approved_row is None:
        raise HTTPException(
            status_code=409,
            detail="Request not found or already reviewed",
        )

    logger.log_event(
        AuditEvent(
            request_id=audit_req_id,
            user_id=inspector["id"],
            role=inspector["role"],
            session_id=existing.get("session_id") or inspector["id"],
            conversation_id=existing.get("conversation_id"),
            layer="approval",
            action="external_email_approved",
            decision="allow",
            reason_code="APPROVAL_APPROVED",
            severity="medium",
            metadata={
                "approval_id": request_id,
                "reviewed_by": reviewed_by,
                "requested_by": existing.get("requested_by"),
                "to": email_to,
            },
        )
    )

    sent_row = db.mark_sent(request_id)
    if sent_row is not None:
        _send_approved_email(to=email_to, subject=email_subject, body=email_body)
        logger.log_event(
            AuditEvent(
                request_id=audit_req_id,
                user_id=inspector["id"],
                role=inspector["role"],
                session_id=existing.get("session_id") or inspector["id"],
                conversation_id=existing.get("conversation_id"),
                layer="approval",
                action="external_email_sent",
                decision="allow",
                reason_code="APPROVAL_EMAIL_SENT",
                severity="medium",
                metadata={
                    "approval_id": request_id,
                    "reviewed_by": reviewed_by,
                    "requested_by": existing.get("requested_by"),
                    "to": email_to,
                },
            )
        )
        return sent_row

    return approved_row
