from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Any
from dotenv import load_dotenv

load_dotenv()

DEFAULT_DB_PATH = "wardenai.db"
DEFAULT_OVERRIDE_KEY = "12"

def get_seed_users() -> list[dict[str, str]]:
    password_variables = {
        "usr_navadeep_chandanam": "SEED_INSPECTOR_PASSWORD",
        "usr_roshini_maidam": "SEED_ROSHINI_PASSWORD",
        "usr_tarvani_nandini": "SEED_TARVANI_PASSWORD",
        "usr_joginipelly_akshith": "SEED_AKSHITH_PASSWORD",
        "usr_navadeep_vandanapu": "SEED_VANDANAPU_PASSWORD",
    }

    users = [
        {
            "id": "usr_navadeep_chandanam",
            "name": "Navadeep Chandanam",
            "email": "navadeep.chandanam@company.com",
            "dept": "Security Inspector",
            "role": "inspector",
        },
        {
            "id": "usr_roshini_maidam",
            "name": "Roshini Maidam",
            "email": "roshini.maidam@company.com",
            "dept": "Engineering",
            "role": "user",
        },
        {
            "id": "usr_tarvani_nandini",
            "name": "Tarvani Nandini",
            "email": "tarvani.nandini@company.com",
            "dept": "Finance",
            "role": "user",
        },
        {
            "id": "usr_joginipelly_akshith",
            "name": "Joginipelly Akshith",
            "email": "joginipelly.akshith@company.com",
            "dept": "Operations",
            "role": "user",
        },
        {
            "id": "usr_navadeep_vandanapu",
            "name": "Navadeep Vandanapu",
            "email": "navadeep.vandanapu@company.com",
            "dept": "Engineering",
            "role": "user",
        },
    ]

    for user in users:
        variable = password_variables[user["id"]]
        password = os.getenv(variable, "").strip()

        if not password:
            raise RuntimeError(f"Missing required environment variable: {variable}")

        user["password"] = password

    return users
def _hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return digest.hex(), salt.hex()


def _verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    computed, _ = _hash_password(password, salt_hex)
    return hmac.compare_digest(computed, stored_hash)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _initials(name: str) -> str:
    parts = [p[0].upper() for p in name.strip().split() if p]
    return "".join(parts[:2]) or "U"


class AuthDB:
    """SQLite store for users, sessions, inspector policies, override key, and warnings."""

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
                    CREATE TABLE IF NOT EXISTS users (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        dept TEXT NOT NULL DEFAULT 'General',
                        role TEXT NOT NULL DEFAULT 'user',
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        allow_protection_toggle INTEGER NOT NULL DEFAULT 1,
                        chat_denied INTEGER NOT NULL DEFAULT 0,
                        is_custom INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sessions (
                        token TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS security_config (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS warnings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id TEXT NOT NULL,
                        to_email TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        body TEXT NOT NULL,
                        sent_by TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                # Ensure verdicts table exists so aggregations never fail on a fresh DB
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
                    "INSERT OR IGNORE INTO security_config (key, value) VALUES (?, ?)",
                    ("override_key", DEFAULT_OVERRIDE_KEY),
                )
                for u in get_seed_users():
                    existing = conn.execute(
                        "SELECT id FROM users WHERE lower(email) = lower(?)",
                        (u["email"],),
                    ).fetchone()
                    if existing is None:
                        pw_hash, pw_salt = _hash_password(u["password"])
                        conn.execute(
                            """
                            INSERT INTO users (
                                id, name, email, dept, role, password_hash, password_salt,
                                allow_protection_toggle, chat_denied, is_custom, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 0, ?)
                            """,
                            (
                                u["id"],
                                u["name"],
                                u["email"].lower(),
                                u["dept"],
                                u["role"],
                                pw_hash,
                                pw_salt,
                                _now_iso(),
                            ),
                        )

    @staticmethod
    def _public_user(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "session_id": row["id"],
            "name": row["name"],
            "initials": _initials(row["name"]),
            "email": row["email"],
            "dept": row["dept"],
            "role": row["role"],
            "allow_protection_toggle": bool(row["allow_protection_toggle"]),
            "chat_denied": bool(row["chat_denied"]),
            "is_custom": bool(row["is_custom"]),
            "created_at": row["created_at"],
        }

    def authenticate(self, email: str, password: str) -> tuple[dict[str, Any] | None, str | None]:
        """Returns (public_user, error_code). error_code in {None, 'invalid', 'denied'}."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE lower(email) = lower(?)",
                (email.strip(),),
            ).fetchone()
        if row is None or not _verify_password(password, row["password_hash"], row["password_salt"]):
            return None, "invalid"
        if row["role"] != "inspector" and bool(row["chat_denied"]):
            return None, "denied"
        return self._public_user(row), None

    def create_session(self, user_id: str) -> str:
        token = secrets.token_urlsafe(32)
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
                    (token, user_id, _now_iso()),
                )
        return token

    def get_user_by_token(self, token: str | None) -> dict[str, Any] | None:
        if not token:
            return None
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT u.* FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
        return self._public_user(row) if row is not None else None

    def delete_session(self, token: str | None) -> None:
        if not token:
            return
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def get_override_key(self) -> str:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT value FROM security_config WHERE key = 'override_key'"
            ).fetchone()
        return str(row["value"]) if row else DEFAULT_OVERRIDE_KEY

    def set_override_key(self, new_key: str) -> str:
        cleaned = new_key.strip()
        if not cleaned:
            raise ValueError("Override key cannot be empty")
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO security_config (key, value) VALUES ('override_key', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (cleaned,),
                )
        return cleaned

    def create_user(
        self,
        *,
        name: str,
        email: str,
        dept: str,
        password: str,
        allow_protection_toggle: bool = True,
    ) -> dict[str, Any]:
        cleaned_email = email.strip().lower()
        slug = "".join(ch if ch.isalnum() else "_" for ch in cleaned_email.split("@")[0]).strip("_")
        user_id = f"usr_{slug}_{secrets.token_hex(2)}"
        pw_hash, pw_salt = _hash_password(password)
        with closing(self._connect()) as conn:
            with conn:
                existing = conn.execute(
                    "SELECT id FROM users WHERE lower(email) = lower(?)",
                    (cleaned_email,),
                ).fetchone()
                if existing is not None:
                    raise ValueError("A user with that email already exists")
                conn.execute(
                    """
                    INSERT INTO users (
                        id, name, email, dept, role, password_hash, password_salt,
                        allow_protection_toggle, chat_denied, is_custom, created_at
                    ) VALUES (?, ?, ?, ?, 'user', ?, ?, ?, 0, 1, ?)
                    """,
                    (
                        user_id,
                        name.strip(),
                        cleaned_email,
                        dept.strip() or "General",
                        pw_hash,
                        pw_salt,
                        1 if allow_protection_toggle else 0,
                        _now_iso(),
                    ),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._public_user(row)

    def delete_user(self, user_id: str) -> bool:
        with closing(self._connect()) as conn:
            with conn:
                row = conn.execute(
                    "SELECT role, is_custom FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if row is None or row["role"] == "inspector" or not bool(row["is_custom"]):
                    return False
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return True

    def update_policy(
        self,
        user_id: str,
        *,
        allow_protection_toggle: bool | None = None,
        chat_denied: bool | None = None,
    ) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            with conn:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if row is None or row["role"] == "inspector":
                    return None
                next_prot = (
                    int(allow_protection_toggle)
                    if allow_protection_toggle is not None
                    else row["allow_protection_toggle"]
                )
                next_denied = int(chat_denied) if chat_denied is not None else row["chat_denied"]
                conn.execute(
                    "UPDATE users SET allow_protection_toggle = ?, chat_denied = ? WHERE id = ?",
                    (next_prot, next_denied, user_id),
                )
                if next_denied:
                    # Immediately invalidate active sessions for denied users
                    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._public_user(updated)

    def record_warning(
        self,
        *,
        user_id: str,
        to_email: str,
        subject: str,
        body: str,
        sent_by: str,
    ) -> dict[str, Any]:
        ts = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO warnings (user_id, to_email, subject, body, sent_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, to_email, subject, body, sent_by, ts),
                )
                wid = cursor.lastrowid
        return {
            "id": wid,
            "user_id": user_id,
            "to_email": to_email,
            "subject": subject,
            "body": body,
            "sent_by": sent_by,
            "created_at": ts,
        }

    def list_users_with_stats(self, include_inspectors: bool = False) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if include_inspectors:
                rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM users WHERE role != 'inspector' ORDER BY created_at ASC"
                ).fetchall()
            verdict_rows = conn.execute(
                """
                SELECT session_id, decision, timestamp
                FROM verdicts
                ORDER BY id ASC
                """
            ).fetchall()
            warn_rows = conn.execute(
                "SELECT user_id, to_email, created_at FROM warnings ORDER BY id DESC"
            ).fetchall()

        stats: dict[str, dict[str, Any]] = {}
        for vr in verdict_rows:
            sid = str(vr["session_id"])
            bucket = stats.setdefault(sid, {"allow": 0, "flag": 0, "block": 0, "last_ts": ""})
            dec = str(vr["decision"]).lower()
            if dec in ("allow", "flag", "block"):
                bucket[dec] += 1
            if vr["timestamp"] and str(vr["timestamp"]) > bucket["last_ts"]:
                bucket["last_ts"] = str(vr["timestamp"])

        latest_warn: dict[str, dict[str, str]] = {}
        for wr in warn_rows:
            uid = str(wr["user_id"])
            if uid not in latest_warn:
                latest_warn[uid] = {"to": wr["to_email"], "ts": wr["created_at"]}

        users: list[dict[str, Any]] = []
        for row in rows:
            pub = self._public_user(row)
            s = stats.get(pub["id"], {"allow": 0, "flag": 0, "block": 0, "last_ts": pub["created_at"]})
            risk = "high" if s["block"] > 0 else ("medium" if s["flag"] > 0 else "low")
            risk_score = s["block"] * 30 + s["flag"] * 10
            pub.update(
                {
                    "allow": s["allow"],
                    "flag": s["flag"],
                    "block": s["block"],
                    "total_events": s["allow"] + s["flag"] + s["block"],
                    "last_ts": s["last_ts"] or pub["created_at"],
                    "risk": risk,
                    "risk_score": risk_score,
                    "warning_sent": pub["id"] in latest_warn,
                    "latest_warning": latest_warn.get(pub["id"]),
                }
            )
            users.append(pub)

        weight = {"high": 3, "medium": 2, "low": 1}
        users.sort(
            key=lambda u: (
                -weight[u["risk"]],
                -u["block"],
                -u["flag"],
                u["last_ts"],
            )
        )
        return users

    def get_user_report(self, user_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return None
            events = conn.execute(
                """
                SELECT id, session_id, layer, decision, score, reason, span,
                       tool_name, tool_args, execution_status, timestamp
                FROM verdicts
                WHERE session_id = ?
                ORDER BY id DESC
                LIMIT 200
                """,
                (user_id,),
            ).fetchall()
            warnings = conn.execute(
                "SELECT id, to_email, subject, sent_by, created_at FROM warnings WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
        pub = self._public_user(row)
        allow = sum(1 for e in events if str(e["decision"]).lower() == "allow")
        flag = sum(1 for e in events if str(e["decision"]).lower() == "flag")
        block = sum(1 for e in events if str(e["decision"]).lower() == "block")
        pub.update(
            {
                "allow": allow,
                "flag": flag,
                "block": block,
                "total_events": len(events),
                "risk": "high" if block > 0 else ("medium" if flag > 0 else "low"),
                "risk_score": block * 30 + flag * 10,
                "events": [dict(e) for e in events],
                "warnings": [dict(w) for w in warnings],
            }
        )
        return pub
