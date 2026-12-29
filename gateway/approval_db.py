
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


class ApprovalDB:
    """Standalone database for general-purpose approval requests."""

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
                        status TEXT NOT NULL DEFAULT 'pending'
                            CHECK(status IN ('pending', 'approved', 'rejected')),
                        reviewed_by TEXT,
                        review_comment TEXT,
                        created_at TEXT NOT NULL,
                        reviewed_at TEXT
                    )
                """)

    def create_request(
        self,
        *,
        title: str,
        description: str,
        requested_by: str,
    ) -> dict[str, Any]:
        title = title.strip()
        description = description.strip()
        requested_by = requested_by.strip()

        if not title or not description or not requested_by:
            raise ValueError("Title, description and requester are required")

        created_at = _now_iso()

        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO approval_requests
                    (title, description, requested_by, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (title, description, requested_by, created_at),
                )
                request_id = cursor.lastrowid

                row = conn.execute(
                    "SELECT * FROM approval_requests WHERE id = ?",
                    (request_id,),
                ).fetchone()

        return dict(row)

    def list_requests(
        self,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM approval_requests
                    WHERE status = ?
                    ORDER BY id DESC
                    """,
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests ORDER BY id DESC"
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
