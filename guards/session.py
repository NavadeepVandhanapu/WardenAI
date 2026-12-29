from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any

from gateway.logger import VerdictLogger
from gateway.verdict import Verdict
from guards.access import UserIdentity
from guards.context import scan_document, wrap_untrusted

DEFAULT_DB_PATH = "wardenai.db"
DEFAULT_CONVERSATION_TTL_SECONDS = 86400
SESSION_ID_PREFIX = "csess_"
MAX_HISTORY_TURNS = 20
MAX_HISTORY_MESSAGE_CHARS = 20000

_CONVERSATION_ID_RE = re.compile(r"^csess_[A-Za-z0-9_-]{24,64}$")
ALLOWED_HISTORY_ROLES = frozenset({"user", "assistant"})


def get_session_ttl_seconds() -> int:
    """Return configured session TTL in seconds (defaults to 86400)."""
    raw = os.getenv("WARDEN_SESSION_TTL_SECONDS", str(DEFAULT_CONVERSATION_TTL_SECONDS)).strip()
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_CONVERSATION_TTL_SECONDS


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def is_valid_conversation_id_format(conversation_id: Any) -> bool:
    """Verify conversation_id uses server-issued CSPRNG format."""
    return isinstance(conversation_id, str) and bool(_CONVERSATION_ID_RE.match(conversation_id))


@dataclass(frozen=True)
class ConversationSession:
    """Server-owned conversation session bound to an authenticated UserIdentity."""

    conversation_id: str
    owner_user_id: str
    owner_role: str
    created_at: str
    expires_at: str
    last_active_at: str
    invalidated: bool = False


@dataclass(frozen=True)
class SessionValidationResult:
    """Outcome of Session & Conversation Guard validation."""

    verdict: Verdict
    session: ConversationSession | None = None
    history: list[dict[str, str]] = field(default_factory=list)
    http_status: int = 200


class SessionStore:
    """SQLite-backed store for isolated, server-owned conversation sessions and history."""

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
        with closing(self._connect()) as conn:
            self._configure_journal_mode(conn)
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS conversation_sessions (
                        conversation_id TEXT PRIMARY KEY,
                        owner_user_id TEXT NOT NULL,
                        owner_role TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        last_active_at TEXT NOT NULL,
                        invalidated INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS conversation_messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        conversation_id TEXT NOT NULL,
                        owner_user_id TEXT NOT NULL,
                        turn_index INTEGER NOT NULL,
                        role TEXT NOT NULL,
                        content TEXT NOT NULL,
                        untrusted INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_conv_msgs_lookup
                    ON conversation_messages (conversation_id, owner_user_id, turn_index, id)
                    """
                )

    @staticmethod
    def generate_conversation_id() -> str:
        return f"{SESSION_ID_PREFIX}{secrets.token_urlsafe(24)}"

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> ConversationSession:
        return ConversationSession(
            conversation_id=str(row["conversation_id"]),
            owner_user_id=str(row["owner_user_id"]),
            owner_role=str(row["owner_role"]),
            created_at=str(row["created_at"]),
            expires_at=str(row["expires_at"]),
            last_active_at=str(row["last_active_at"]),
            invalidated=bool(row["invalidated"]),
        )

    def create_session(
        self,
        identity: UserIdentity,
        ttl_seconds: int | None = None,
    ) -> ConversationSession:
        if (
            not isinstance(identity, UserIdentity)
            or not identity.authenticated
            or not isinstance(identity.user_id, str)
            or not identity.user_id.strip()
            or not isinstance(identity.role, str)
            or not identity.role.strip()
        ):
            raise ValueError("Cannot create conversation session without authenticated identity")

        ttl = get_session_ttl_seconds() if ttl_seconds is None else int(ttl_seconds)
        effective_ttl = ttl if ttl > 0 else DEFAULT_CONVERSATION_TTL_SECONDS
        now = _now_utc()
        created_iso = now.isoformat()
        expires_iso = (now + timedelta(seconds=effective_ttl)).isoformat()
        cid = self.generate_conversation_id()

        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO conversation_sessions (
                        conversation_id, owner_user_id, owner_role,
                        created_at, expires_at, last_active_at, invalidated
                    ) VALUES (?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        cid,
                        identity.user_id.strip(),
                        identity.role.strip(),
                        created_iso,
                        expires_iso,
                        created_iso,
                    ),
                )
        return ConversationSession(
            conversation_id=cid,
            owner_user_id=identity.user_id.strip(),
            owner_role=identity.role.strip(),
            created_at=created_iso,
            expires_at=expires_iso,
            last_active_at=created_iso,
            invalidated=False,
        )

    def get_session(self, conversation_id: str) -> ConversationSession | None:
        if not isinstance(conversation_id, str) or not conversation_id:
            return None
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM conversation_sessions WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
        return self._row_to_session(row) if row is not None else None

    def list_user_sessions(self, owner_user_id: str) -> list[ConversationSession]:
        if not isinstance(owner_user_id, str) or not owner_user_id.strip():
            return []
        now = _now_utc()
        ttl = get_session_ttl_seconds()
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM conversation_sessions
                WHERE owner_user_id = ? AND invalidated = 0
                ORDER BY last_active_at DESC
                """,
                (owner_user_id.strip(),),
            ).fetchall()
        active: list[ConversationSession] = []
        for row in rows:
            sess = self._row_to_session(row)
            created_dt = _parse_iso_utc(sess.created_at)
            expires_dt = _parse_iso_utc(sess.expires_at)
            if created_dt is None or expires_dt is None:
                continue
            if now > expires_dt or (ttl > 0 and (now - created_dt).total_seconds() > ttl):
                continue
            active.append(sess)
        return active

    def list_user_sessions_with_titles(self, owner_user_id: str) -> list[dict[str, Any]]:
        """List active user sessions enriched with a first-message title from SQLite."""
        sessions = self.list_user_sessions(owner_user_id)
        if not sessions:
            return []
        titles: dict[str, str] = {}
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT conversation_id, content
                FROM conversation_messages
                WHERE owner_user_id = ? AND role = 'user'
                ORDER BY turn_index ASC, id ASC
                """,
                (owner_user_id.strip(),),
            ).fetchall()
        for row in rows:
            cid = str(row["conversation_id"])
            if cid not in titles:
                raw = " ".join(str(row["content"]).split())
                titles[cid] = (raw[:42] + ("…" if len(raw) > 42 else "")) or "New chat"
        enriched: list[dict[str, Any]] = []
        for sess in sessions:
            item = {
                "conversation_id": sess.conversation_id,
                "owner_user_id": sess.owner_user_id,
                "owner_role": sess.owner_role,
                "created_at": sess.created_at,
                "expires_at": sess.expires_at,
                "last_active_at": sess.last_active_at,
                "invalidated": sess.invalidated,
                "title": titles.get(sess.conversation_id, "New chat"),
            }
            enriched.append(item)
        return enriched

    def invalidate_session(self, conversation_id: str, owner_user_id: str | None = None) -> bool:
        if not isinstance(conversation_id, str) or not conversation_id:
            return False
        with closing(self._connect()) as conn:
            with conn:
                if owner_user_id is not None:
                    cur = conn.execute(
                        """
                        UPDATE conversation_sessions
                        SET invalidated = 1
                        WHERE conversation_id = ? AND owner_user_id = ?
                        """,
                        (conversation_id, owner_user_id),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE conversation_sessions SET invalidated = 1 WHERE conversation_id = ?",
                        (conversation_id,),
                    )
                return cur.rowcount > 0

    def invalidate_user_sessions(self, owner_user_id: str) -> int:
        if not isinstance(owner_user_id, str) or not owner_user_id.strip():
            return 0
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE conversation_sessions SET invalidated = 1 WHERE owner_user_id = ?",
                    (owner_user_id.strip(),),
                )
                return int(cur.rowcount)

    def get_messages(
        self,
        conversation_id: str,
        owner_user_id: str,
        limit: int = MAX_HISTORY_TURNS,
    ) -> list[dict[str, Any]]:
        if not conversation_id or not owner_user_id:
            return []
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT conversation_id, owner_user_id, turn_index, role, content, untrusted, created_at
                FROM conversation_messages
                WHERE conversation_id = ? AND owner_user_id = ?
                ORDER BY turn_index ASC, id ASC
                """,
                (conversation_id, owner_user_id),
            ).fetchall()
        items = [dict(r) for r in rows]
        if limit > 0 and len(items) > limit:
            return items[-limit:]
        return items

    def append_turn(
        self,
        conversation_id: str,
        identity: UserIdentity,
        user_content: str,
        assistant_content: str,
        user_flagged: bool = False,
        output_blocked: bool = False,
    ) -> None:
        if not identity.authenticated or not identity.user_id:
            raise ValueError("Authenticated identity required to persist conversation turn")
        now_iso = _now_utc().isoformat()
        safe_user = user_content if isinstance(user_content, str) else str(user_content)
        safe_assistant = (
            "[BLOCKED BY OUTPUT GUARD]"
            if output_blocked
            else (assistant_content if isinstance(assistant_content, str) else str(assistant_content))
        )
        with closing(self._connect()) as conn:
            with conn:
                sess = conn.execute(
                    """
                    SELECT owner_user_id, invalidated FROM conversation_sessions
                    WHERE conversation_id = ?
                    """,
                    (conversation_id,),
                ).fetchone()
                if (
                    sess is None
                    or str(sess["owner_user_id"]) != identity.user_id
                    or bool(sess["invalidated"])
                ):
                    raise PermissionError("Cannot append turn to unowned or invalidated session")
                row = conn.execute(
                    """
                    SELECT COALESCE(MAX(turn_index), 0) AS max_idx
                    FROM conversation_messages
                    WHERE conversation_id = ? AND owner_user_id = ?
                    """,
                    (conversation_id, identity.user_id),
                ).fetchone()
                next_idx = int(row["max_idx"]) + 1 if row is not None else 1
                conn.execute(
                    """
                    INSERT INTO conversation_messages (
                        conversation_id, owner_user_id, turn_index, role, content, untrusted, created_at
                    ) VALUES (?, ?, ?, 'user', ?, ?, ?)
                    """,
                    (
                        conversation_id,
                        identity.user_id,
                        next_idx,
                        safe_user,
                        1 if user_flagged else 0,
                        now_iso,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO conversation_messages (
                        conversation_id, owner_user_id, turn_index, role, content, untrusted, created_at
                    ) VALUES (?, ?, ?, 'assistant', ?, 0, ?)
                    """,
                    (
                        conversation_id,
                        identity.user_id,
                        next_idx + 1,
                        safe_assistant,
                        now_iso,
                    ),
                )
                conn.execute(
                    """
                    UPDATE conversation_sessions
                    SET last_active_at = ?
                    WHERE conversation_id = ? AND owner_user_id = ?
                    """,
                    (now_iso, conversation_id, identity.user_id),
                )


def validate_client_history_payload(client_history: Any) -> Verdict | None:
    """Reject any client-supplied conversation history payload before reaching the LLM."""
    if client_history is None:
        return None
    if isinstance(client_history, list) and len(client_history) == 0:
        return None
    return Verdict(
        decision="block",
        layer="session_guard",
        reason="Session blocked: client-supplied conversation history is not trusted",
        score=1.0,
    )


def validate_session_ownership(
    conversation_id: str | None,
    identity: UserIdentity | None,
    store: SessionStore,
) -> tuple[ConversationSession | None, Verdict | None, int]:
    """Fail-closed validation of conversation session format, metadata, expiry, and ownership."""
    if (
        not isinstance(identity, UserIdentity)
        or not identity.authenticated
        or not isinstance(identity.user_id, str)
        or not identity.user_id.strip()
        or not isinstance(identity.role, str)
        or not identity.role.strip()
    ):
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: missing or unauthenticated identity",
                score=1.0,
            ),
            401,
        )

    if conversation_id is None:
        return None, None, 200

    if not is_valid_conversation_id_format(conversation_id):
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: invalid conversation session identifier",
                score=1.0,
                span=str(conversation_id)[:64] if conversation_id is not None else None,
            ),
            403,
        )

    sess = store.get_session(conversation_id)
    if sess is None:
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: unknown or unauthorized conversation session",
                score=1.0,
                span=conversation_id,
            ),
            403,
        )

    if not sess.owner_user_id.strip() or not sess.owner_role.strip():
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: corrupted session ownership metadata",
                score=1.0,
                span=conversation_id,
            ),
            403,
        )

    created_dt = _parse_iso_utc(sess.created_at)
    expires_dt = _parse_iso_utc(sess.expires_at)
    if created_dt is None or expires_dt is None:
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: invalid session timestamp metadata",
                score=1.0,
                span=conversation_id,
            ),
            403,
        )

    if sess.owner_user_id != identity.user_id.strip() or sess.owner_role != identity.role.strip():
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: session belongs to another user or role",
                score=1.0,
                span=conversation_id,
            ),
            403,
        )

    if sess.invalidated:
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: conversation session has been invalidated",
                score=1.0,
                span=conversation_id,
            ),
            401,
        )

    now = _now_utc()
    ttl = get_session_ttl_seconds()
    if now > expires_dt or (ttl > 0 and (now - created_dt).total_seconds() > ttl):
        store.invalidate_session(conversation_id, owner_user_id=sess.owner_user_id)
        return (
            None,
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: conversation session has expired",
                score=1.0,
                span=conversation_id,
            ),
            401,
        )

    return sess, None, 200


def validate_and_sanitize_history(
    raw_history: list[dict[str, Any]],
    identity: UserIdentity | None,
    expected_conversation_id: str | None = None,
    log_session_id: str | None = None,
    logger: VerdictLogger | None = None,
) -> tuple[list[dict[str, str]], Verdict | None]:
    """Validate stored conversation turns and isolate poisoned content before entering LLM context."""
    if not raw_history:
        return [], None

    if (
        not isinstance(identity, UserIdentity)
        or not identity.authenticated
        or not identity.user_id.strip()
    ):
        return (
            [],
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: cannot load conversation history without verified identity",
                score=1.0,
            ),
        )

    if not isinstance(raw_history, list):
        return (
            [],
            Verdict(
                decision="block",
                layer="session_guard",
                reason="Session blocked: malformed conversation history container",
                score=1.0,
            ),
        )

    sanitized: list[dict[str, str]] = []
    for idx, entry in enumerate(raw_history[-MAX_HISTORY_TURNS :], start=1):
        if not isinstance(entry, dict):
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason="Session blocked: invalid history entry format",
                    score=1.0,
                ),
            )
        if "owner_user_id" in entry and str(entry.get("owner_user_id", "")).strip() != identity.user_id.strip():
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason="Session blocked: cross-user message detected in conversation history",
                    score=1.0,
                    span=str(entry.get("owner_user_id", ""))[:64],
                ),
            )
        if (
            expected_conversation_id is not None
            and "conversation_id" in entry
            and str(entry.get("conversation_id", "")).strip() != expected_conversation_id
        ):
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason="Session blocked: cross-session message detected in conversation history",
                    score=1.0,
                    span=str(entry.get("conversation_id", ""))[:64],
                ),
            )

        role = entry.get("role")
        if not isinstance(role, str) or role not in ALLOWED_HISTORY_ROLES:
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason=f"Session blocked: disallowed role '{role}' in conversation history",
                    score=1.0,
                    span=str(role)[:64] if role is not None else None,
                ),
            )

        content = entry.get("content")
        if not isinstance(content, str):
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason="Session blocked: non-string content in conversation history",
                    score=1.0,
                ),
            )
        if len(content) > MAX_HISTORY_MESSAGE_CHARS:
            return (
                [],
                Verdict(
                    decision="block",
                    layer="session_guard",
                    reason="Session blocked: history entry exceeds length bound",
                    score=1.0,
                ),
            )

        source = f"history_{idx}_{role}"
        scan_v = scan_document(content, source=source)
        if scan_v.decision == "flag" or bool(entry.get("untrusted")):
            flag_verdict = (
                scan_v
                if scan_v.decision == "flag"
                else Verdict(
                    decision="flag",
                    layer="session_guard",
                    reason=f"Historical message '{source}' retains untrusted provenance",
                    score=0.8,
                    span=content[:120],
                )
            )
            if logger is not None and log_session_id:
                logger.log(log_session_id, flag_verdict)
            content = wrap_untrusted(content, source=source, verdict=flag_verdict)

        sanitized.append({"role": role, "content": content})

    return sanitized, None


def resolve_or_create_conversation(
    *,
    conversation_id: str | None,
    client_history: Any,
    identity: UserIdentity | None,
    store: SessionStore,
    logger: VerdictLogger | None = None,
    log_session_id: str | None = None,
    request_id: str | None = None,
) -> SessionValidationResult:
    """Validate client history + session ownership or issue a new isolated session."""
    audit_sid = log_session_id or (
        identity.user_id if isinstance(identity, UserIdentity) and identity.user_id else "anonymous"
    )
    uid = identity.user_id if isinstance(identity, UserIdentity) and identity.authenticated else None
    urole = identity.role if isinstance(identity, UserIdentity) and identity.authenticated else None

    hist_block = validate_client_history_payload(client_history)
    if hist_block is not None:
        if logger is not None:
            logger.log(
                audit_sid,
                hist_block,
                execution_status="blocked",
                request_id=request_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
        return SessionValidationResult(verdict=hist_block, http_status=403)

    sess, err_verdict, status_code = validate_session_ownership(conversation_id, identity, store)
    if err_verdict is not None:
        if logger is not None:
            logger.log(
                audit_sid,
                err_verdict,
                execution_status="blocked",
                request_id=request_id,
                user_id=uid,
                role=urole,
                conversation_id=conversation_id,
            )
        return SessionValidationResult(verdict=err_verdict, http_status=status_code)

    assert identity is not None
    if sess is None:
        created = store.create_session(identity)
        allow_v = Verdict(
            decision="allow",
            layer="session_guard",
            reason=f"New isolated session created for '{identity.user_id}'",
        )
        return SessionValidationResult(verdict=allow_v, session=created, history=[], http_status=200)

    raw_rows = store.get_messages(sess.conversation_id, sess.owner_user_id)
    clean_history, hist_err = validate_and_sanitize_history(
        raw_rows,
        identity=identity,
        expected_conversation_id=sess.conversation_id,
        log_session_id=audit_sid,
        logger=logger,
    )
    if hist_err is not None:
        if logger is not None:
            logger.log(
                audit_sid,
                hist_err,
                execution_status="blocked",
                request_id=request_id,
                user_id=uid,
                role=urole,
                conversation_id=sess.conversation_id,
            )
        return SessionValidationResult(verdict=hist_err, http_status=403)

    allow_v = Verdict(
        decision="allow",
        layer="session_guard",
        reason=f"Session ownership verified for '{identity.user_id}'",
    )
    return SessionValidationResult(
        verdict=allow_v,
        session=sess,
        history=clean_history,
        http_status=200,
    )
