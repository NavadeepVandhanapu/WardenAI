
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import os
import sqlite3
from typing import Any

DEFAULT_DB_PATH = "wardenai.db"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


VALID_RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})

_EXTRA_COLUMNS: tuple[tuple[str, str], ...] = (
    ("request_type", "TEXT NOT NULL DEFAULT 'general'"),
    ("risk_level", "TEXT NOT NULL DEFAULT 'medium'"),
    ("target_resource", "TEXT"),
    ("action_payload", "TEXT"),
    ("guard_layer", "TEXT"),
    ("reason", "TEXT"),
    ("email_to", "TEXT"),
    ("email_subject", "TEXT"),
    ("email_body", "TEXT"),
    ("user_id", "TEXT"),
    ("user_role", "TEXT"),
    ("user_message", "TEXT"),
    ("session_id", "TEXT"),
    ("conversation_id", "TEXT"),
    ("request_id", "TEXT"),
    ("sent_at", "TEXT"),
)


class ApprovalDB:
    """Standalone database for detailed human-in-the-loop approval requests."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or os.getenv("WARDEN_DB_PATH") or DEFAULT_DB_PATH
        self.db_path = str(resolved)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS approval_requests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        title TEXT NOT NULL,
                        description TEXT NOT NULL,
                        requested_by TEXT NOT NULL,
                        request_type TEXT NOT NULL DEFAULT 'general',
                        risk_level TEXT NOT NULL DEFAULT 'medium',
                        target_resource TEXT,
                        action_payload TEXT,
                        guard_layer TEXT,
                        reason TEXT,
                        status TEXT NOT NULL DEFAULT 'pending'
                            CHECK(status IN ('pending', 'approved', 'rejected')),
                        reviewed_by TEXT,
                        review_comment TEXT,
                        created_at TEXT NOT NULL,
                        reviewed_at TEXT
                    )
                """)
                existing_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(approval_requests)").fetchall()
                }
                for col_name, col_def in _EXTRA_COLUMNS:
                    if col_name not in existing_cols:
                        conn.execute(
                            f"ALTER TABLE approval_requests ADD COLUMN {col_name} {col_def}"
                        )

    def create_request(
        self,
        *,
        title: str,
        description: str,
        requested_by: str,
        request_type: str = "general",
        risk_level: str = "medium",
        target_resource: str | None = None,
        action_payload: str | None = None,
        guard_layer: str | None = None,
        reason: str | None = None,
        email_to: str | None = None,
        email_subject: str | None = None,
        email_body: str | None = None,
        user_id: str | None = None,
        user_role: str | None = None,
        user_message: str | None = None,
        session_id: str | None = None,
        conversation_id: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        title = title.strip()
        description = description.strip()
        requested_by = requested_by.strip()
        req_type = (request_type or "general").strip().lower().replace(" ", "_") or "general"
        risk = (risk_level or "medium").strip().lower()
        if risk not in VALID_RISK_LEVELS:
            raise ValueError("risk_level must be one of: low, medium, high, critical")

        if not title or not description or not requested_by:
            raise ValueError("Title, description and requester are required")

        created_at = _now_iso()

        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO approval_requests
                    (title, description, requested_by, request_type, risk_level,
                     target_resource, action_payload, guard_layer, reason,
                     email_to, email_subject, email_body, user_id, user_role,
                     user_message, session_id, conversation_id, request_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        title,
                        description,
                        requested_by,
                        req_type,
                        risk,
                        target_resource.strip() if target_resource else None,
                        action_payload if action_payload is not None else None,
                        guard_layer.strip() if guard_layer else None,
                        reason.strip() if reason else None,
                        email_to,
                        email_subject,
                        email_body,
                        user_id,
                        user_role,
                        user_message,
                        session_id,
                        conversation_id,
                        request_id,
                        created_at,
                    ),
                )
                new_id = cursor.lastrowid

                row = conn.execute(
                    "SELECT * FROM approval_requests WHERE id = ?",
                    (new_id,),
                ).fetchone()

        return dict(row)

    def get_request(self, request_id: int) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def mark_sent(self, request_id: int) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    UPDATE approval_requests
                    SET sent_at = ?
                    WHERE id = ? AND status = 'approved' AND sent_at IS NULL
                    """,
                    (_now_iso(), request_id),
                )
                if cursor.rowcount == 0:
                    return None
                row = conn.execute(
                    "SELECT * FROM approval_requests WHERE id = ?",
                    (request_id,),
                ).fetchone()
        return dict(row)

    def list_requests(
        self,
        status: str | None = None,
        request_type: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if request_type:
            clauses.append("request_type = ?")
            params.append(request_type.strip().lower().replace(" ", "_"))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT * FROM approval_requests {where} ORDER BY id DESC",
                tuple(params),
            ).fetchall()

        return [dict(row) for row in rows]

    def review_request(
        self,
        request_id: int,
        *,
        decision: str,
        reviewed_by: str,
        comment: str = "",
    ) -> dict[str, Any] | None:
        decision = decision.strip().lower()
        reviewed_by = reviewed_by.strip()

        if decision not in {"approved", "rejected"}:
            raise ValueError("Decision must be approved or rejected")

        if not reviewed_by:
            raise ValueError("Reviewer is required")

        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    UPDATE approval_requests
                    SET status = ?, reviewed_by = ?,
                        review_comment = ?, reviewed_at = ?
                    WHERE id = ? AND status = 'pending'
                    """,
                    (
                        decision,
                        reviewed_by,
                        comment.strip(),
                        _now_iso(),
                        request_id,
                    ),
                )

                if cursor.rowcount == 0:
                    return None

                row = conn.execute(
                    "SELECT * FROM approval_requests WHERE id = ?",
                    (request_id,),
                ).fetchone()

        return dict(row)
