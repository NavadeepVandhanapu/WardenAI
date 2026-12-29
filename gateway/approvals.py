
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from gateway.approval_db import ApprovalDB

router = APIRouter(prefix="/api/approvals", tags=["Approvals"])


class ApprovalRequest(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    description: str = Field(min_length=1, max_length=2000)
    requested_by: str = Field(min_length=1, max_length=150)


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
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/")
def get_requests(status: str | None = None):
    db = ApprovalDB()

    if status and status not in {"pending", "approved", "rejected"}:
        raise HTTPException(status_code=400, detail="Invalid status")

    return {"requests": db.list_requests(status)}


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
