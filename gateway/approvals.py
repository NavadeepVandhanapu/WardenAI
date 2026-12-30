
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from gateway.approval_db import ApprovalDB

router = APIRouter(prefix="/api/approvals", tags=["Approvals"])


class ApprovalRequest(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    description: str = Field(min_length=1, max_length=2000)
    requested_by: str = Field(min_length=1, max_length=150)
    request_type: str = Field(default="general", max_length=64)
    risk_level: str = Field(default="medium", max_length=16)
    target_resource: str | None = Field(default=None, max_length=500)
    action_payload: str | None = Field(default=None, max_length=2000)
    guard_layer: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=1000)


class ApprovalReview(BaseModel):
    decision: str
    reviewed_by: str = Field(min_length=1, max_length=150)
    comment: str = Field(default="", max_length=1000)


@router.post("/")
def submit_request(request: ApprovalRequest):
    db = ApprovalDB()

    try:
        return db.create_request(
            title=request.title,
            description=request.description,
            requested_by=request.requested_by,
            request_type=request.request_type,
            risk_level=request.risk_level,
            target_resource=request.target_resource,
            action_payload=request.action_payload,
            guard_layer=request.guard_layer,
            reason=request.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/")
def get_requests(status: str | None = None, request_type: str | None = None):
    db = ApprovalDB()

    if status and status not in {"pending", "approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Invalid status")

    return {"requests": db.list_requests(status=status, request_type=request_type)}


@router.post("/{request_id}/review")
def review_request(request_id: int, review: ApprovalReview):
    db = ApprovalDB()

    try:
        result = db.review_request(
            request_id,
            decision=review.decision,
            reviewed_by=review.reviewed_by,
            comment=review.comment,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if result is None:
        raise HTTPException(
            status_code=409,
            detail="Request not found or already reviewed",
        )

    return result
