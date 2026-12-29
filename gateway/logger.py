from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
from typing import Any

from gateway.audit import (
    AuditEvent,
    AuditSeverity,
    map_verdict_reason_code,
    map_verdict_severity,
    new_request_id,
    sanitize_log_text,
    sanitize_metadata,
    sanitize_tool_args_for_storage,
)
from gateway.verdict import Verdict

DEFAULT_DB_PATH = "wardenai.db"
_LOGGER = logging.getLogger(__name__)


class VerdictLogger:
    """SQLite logger persisting every security Verdict and centralized AuditEvent."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or os.getenv("WARDEN_DB_PATH") or DEFAULT_DB_PATH
        self.db_path = str(resolved)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def _configure_journal_mode(self, conn: sqlite3.Connection) -> None:
        if self.db_path == ":memory:":
            return
        try:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            current_mode = str(row[0]).lower() if row and row[0] is not None else ""
            if current_mode != "wal":
                conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.OperationalError:
            pass

    def _init_db(self) -> None:
        try:
            with closing(self._connect()) as conn:
                self._configure_journal_mode(conn)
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
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_events (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            event_id TEXT NOT NULL UNIQUE,
                            timestamp TEXT NOT NULL,
                            request_id TEXT NOT NULL,
                            user_id TEXT,
                            role TEXT,
                            session_id TEXT,
                            conversation_id TEXT,
                            layer TEXT NOT NULL,
                            action TEXT,
                            decision TEXT NOT NULL,
                            reason_code TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            metadata TEXT NOT NULL DEFAULT '{}'
                        )
                        """
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events (timestamp)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_events (user_id)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_audit_sess ON audit_events (session_id, conversation_id)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_audit_layer_dec ON audit_events (layer, decision)"
                    )
        except Exception as exc:
            _LOGGER.warning("Audit DB initialization failed safely: %s", sanitize_log_text(exc))

    def _insert_audit_event(self, conn: sqlite3.Connection, event: AuditEvent) -> str:
        safe = event.sanitized()
        conn.execute(
            """
            INSERT INTO audit_events (
                event_id, timestamp, request_id, user_id, role,
                session_id, conversation_id, layer, action,
                decision, reason_code, severity, metadata
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                safe.event_id,
                safe.timestamp,
                safe.request_id,
                safe.user_id,
                safe.role,
                safe.session_id,
                safe.conversation_id,
                safe.layer,
                safe.action,
                safe.decision,
                safe.reason_code,
                safe.severity,
                json.dumps(safe.metadata, sort_keys=True),
            ),
        )
        return safe.event_id

    def log_event(self, event: AuditEvent) -> str | None:
        """Persist a structured AuditEvent without allowing DB errors to alter security enforcement."""
        try:
            with closing(self._connect()) as conn:
                with conn:
                    return self._insert_audit_event(conn, event)
        except Exception as exc:
            _LOGGER.warning("Audit event persistence failed safely: %s", sanitize_log_text(exc))
            return None

    def log(
        self,
        session_id: str,
        verdict: Verdict,
        tool_name: str | None = None,
        tool_args: dict[str, Any] | None = None,
        execution_status: str | None = None,
        timestamp: str | None = None,
        *,
        request_id: str | None = None,
        user_id: str | None = None,
        role: str | None = None,
        conversation_id: str | None = None,
        reason_code: str | None = None,
        severity: AuditSeverity | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        safe_session = sanitize_log_text(session_id, max_len=128) or "unknown"
        safe_reason = sanitize_log_text(verdict.reason, max_len=300) or ""
        safe_tool_name = sanitize_log_text(tool_name, max_len=128)
        safe_exec_status = sanitize_log_text(execution_status, max_len=64)
        sanitized_args = sanitize_tool_args_for_storage(tool_args)
        serialized_args = json.dumps(sanitized_args) if sanitized_args is not None else None

        span_to_store = verdict.span
        if (
            isinstance(verdict.reason, str)
            and verdict.reason.startswith("Secret:")
            and isinstance(span_to_store, str)
            and span_to_store.upper() != "WARDEN-CANARY-92831"
        ):
            span_to_store = f"{span_to_store[:4]}...[masked]"
        else:
            span_to_store = sanitize_log_text(span_to_store, max_len=240)

        audit_meta: dict[str, Any] = dict(metadata or {})
        audit_meta.setdefault("score", round(float(verdict.score), 4))
        if safe_exec_status:
            audit_meta.setdefault("execution_status", safe_exec_status)
        if verdict.decision == "flag":
            audit_meta["flagged"] = True
        if sanitized_args is not None:
            audit_meta["tool_args"] = sanitized_args
        if span_to_store:
            audit_meta["span"] = span_to_store
        audit_meta["reason"] = safe_reason

        audit_event = AuditEvent(
            timestamp=ts,
            request_id=request_id or new_request_id(),
            user_id=user_id,
            role=role,
            session_id=safe_session,
            conversation_id=conversation_id,
            layer=verdict.layer,
            action=safe_tool_name or safe_exec_status,
            decision="block" if verdict.decision == "block" else "allow",
            reason_code=reason_code
            or map_verdict_reason_code(verdict.layer, verdict.decision, verdict.reason),
            severity=severity
            or map_verdict_severity(verdict.layer, verdict.decision, verdict.reason),
            metadata=sanitize_metadata(audit_meta),
        )

        try:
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
                            safe_session,
                            verdict.layer,
                            verdict.decision,
                            verdict.score,
                            safe_reason,
                            span_to_store,
                            safe_tool_name,
                            serialized_args,
                            safe_exec_status,
                            ts,
                        ),
                    )
                    self._insert_audit_event(conn, audit_event)
                    return int(cursor.lastrowid)
        except Exception as exc:
            _LOGGER.warning("Verdict/Audit log failed safely: %s", sanitize_log_text(exc))
            return -1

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

    def query_audit_events(
        self,
        *,
        start_time: str | None = None,
        end_time: str | None = None,
        user_id: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
        layer: str | None = None,
        decision: str | None = None,
        severity: str | None = None,
        reason_code: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        conditions: list[str] = []
        params: list[Any] = []
        if start_time is not None and start_time.strip():
            conditions.append("timestamp >= ?")
            params.append(start_time.strip())
        if end_time is not None and end_time.strip():
            conditions.append("timestamp <= ?")
            params.append(end_time.strip())
        if user_id is not None and user_id.strip():
            conditions.append("user_id = ?")
            params.append(user_id.strip())
        if session_id is not None and session_id.strip():
            conditions.append("(session_id = ? OR conversation_id = ?)")
            params.extend([session_id.strip(), session_id.strip()])
        if request_id is not None and request_id.strip():
            conditions.append("request_id = ?")
            params.append(request_id.strip())
        if layer is not None and layer.strip():
            conditions.append("layer = ?")
            params.append(layer.strip().lower())
        if decision is not None and decision.strip():
            conditions.append("decision = ?")
            params.append(decision.strip().lower())
        if severity is not None and severity.strip():
            conditions.append("severity = ?")
            params.append(severity.strip().lower())
        if reason_code is not None and reason_code.strip():
            conditions.append("reason_code = ?")
            params.append(reason_code.strip().upper())

        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query = f"SELECT * FROM audit_events {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 2000)))
        with closing(self._connect()) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["metadata"] = json.loads(item.get("metadata") or "{}")
            except (ValueError, TypeError):
                item["metadata"] = {}
            results.append(item)
        return results

    def compute_audit_metrics(
        self,
        *,
        start_time: str | None = None,
        end_time: str | None = None,
        suspicious_threshold: int = 3,
    ) -> dict[str, Any]:
        conditions: list[str] = []
        params: list[Any] = []
        if start_time is not None and start_time.strip():
            conditions.append("timestamp >= ?")
            params.append(start_time.strip())
        if end_time is not None and end_time.strip():
            conditions.append("timestamp <= ?")
            params.append(end_time.strip())
        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""
                SELECT request_id, user_id, session_id, layer, decision, severity, reason_code
                FROM audit_events
                {where_sql}
                """,
                tuple(params),
            ).fetchall()

        decisions = {"allow": 0, "block": 0, "error": 0}
        blocks_by_layer: dict[str, int] = {}
        request_ids: set[str] = set()
        auth_failures = 0
        actor_blocks: dict[str, dict[str, Any]] = {}

        for row in rows:
            req_id = str(row["request_id"] or "")
            if req_id:
                request_ids.add(req_id)
            dec = str(row["decision"] or "").lower()
            if dec in decisions:
                decisions[dec] += 1
            layer_name = str(row["layer"] or "unknown").lower()
            if dec == "block":
                blocks_by_layer[layer_name] = blocks_by_layer.get(layer_name, 0) + 1
                if layer_name == "auth":
                    auth_failures += 1
                actor = str(row["user_id"] or row["session_id"] or "anonymous")
                bucket = actor_blocks.setdefault(
                    actor,
                    {"actor": actor, "block_count": 0, "layers": set()},
                )
                bucket["block_count"] += 1
                bucket["layers"].add(layer_name)

        suspicious_activity = [
            {
                "actor": item["actor"],
                "block_count": item["block_count"],
                "layers": sorted(item["layers"]),
            }
            for item in actor_blocks.values()
            if item["block_count"] >= max(1, suspicious_threshold)
        ]
        suspicious_activity.sort(key=lambda x: (-x["block_count"], x["actor"]))

        return {
            "total_events": len(rows),
            "total_requests": len(request_ids),
            "decisions": decisions,
            "blocks_by_layer": blocks_by_layer,
            "auth_failures": auth_failures,
            "suspicious_activity": suspicious_activity,
        }
