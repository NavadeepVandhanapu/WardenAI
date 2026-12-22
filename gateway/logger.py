from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gateway.verdict import Verdict

DEFAULT_DB_PATH = "wardenai.db"


class VerdictLogger:
    """SQLite logger persisting every security layer Verdict."""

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
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS verdicts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        layer TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        score REAL NOT NULL,
                        reason TEXT NOT NULL,
                        span TEXT,
                        tool_name TEXT,
                        tool_args TEXT,
                        execution_status TEXT,
                        timestamp TEXT NOT NULL
                    )
                    """
                )

    def log(
        self,
        session_id: str,
        verdict: Verdict,
        tool_name: str | None = None,
        tool_args: dict[str, Any] | None = None,
        execution_status: str | None = None,
        timestamp: str | None = None,
    ) -> int:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        serialized_args = json.dumps(tool_args) if tool_args is not None else None
        span_to_store = verdict.span
        if (
            isinstance(verdict.reason, str)
            and verdict.reason.startswith("Secret:")
            and isinstance(span_to_store, str)
            and span_to_store.upper() != "WARDEN-CANARY-92831"
        ):
            span_to_store = f"{span_to_store[:4]}...[masked]"
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO verdicts (
                        session_id,
                        layer,
                        decision,
                        score,
                        reason,
                        span,
                        tool_name,
                        tool_args,
                        execution_status,
                        timestamp
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        verdict.layer,
                        verdict.decision,
                        verdict.score,
                        verdict.reason,
                        span_to_store,
                        tool_name,
                        serialized_args,
                        execution_status,
                        ts,
                    ),
                )
                return int(cursor.lastrowid)

    def fetch_by_session(self, session_id: str, descending: bool = False) -> list[dict[str, Any]]:
        order = "DESC" if descending else "ASC"
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT * FROM verdicts WHERE session_id = ? ORDER BY id {order}",
                (session_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def query_logs(
        self,
        decision: str | None = None,
        layer: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        conditions: list[str] = []
        params: list[Any] = []
        if decision is not None and decision.strip():
            conditions.append("decision = ?")
            params.append(decision.strip().lower())
        if layer is not None and layer.strip():
            conditions.append("layer = ?")
            params.append(layer.strip().lower())
        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT * FROM verdicts {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with closing(self._connect()) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            return [dict(row) for row in rows]

    def count_by_decision(self) -> dict[str, int]:
        counts = {"allow": 0, "flag": 0, "block": 0}
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT decision, COUNT(*) AS cnt FROM verdicts GROUP BY decision"
            ).fetchall()
        for row in rows:
            key = str(row["decision"]).lower()
            if key in counts:
                counts[key] = int(row["cnt"])
        return counts
