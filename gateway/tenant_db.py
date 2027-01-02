"""Multi-tenant SQLite store for per-company Security Inspectors.

Every connected chatbot is treated as an isolated company (tenant) with its own:
- persisted connection status & call/flag/block counters
- optional UI-managed YAML policy stored directly in SQLite (`policy_yaml`)
- optional scrypt-hashed API key for authenticating /api/guard/* calls
- optional scrypt-hashed per-company Protection Override Key
- dedicated Security Inspector account(s) and bearer sessions
- isolated end-user directory (add/remove, protection toggle, deny/restore access)
- isolated warnings & Human-in-the-Loop approval queue

Verdicts themselves remain stored in the existing `verdicts` table under
`session_id = f"ext:{tenant_id}:{user_id}"`, so every query filters strictly
by the `ext:{tenant_id}:` prefix and Company A can never see Company B's data.
"""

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

import yaml

DEFAULT_DB_PATH = "wardenai.db"
TENANT_SESSION_TTL_SECONDS = 86400
VALID_RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})

_TENANT_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("policy_yaml", "TEXT"),
    ("override_key_hash", "TEXT"),
    ("override_key_salt", "TEXT"),
    ("service_paused", "INTEGER NOT NULL DEFAULT 0"),
)

_TENANT_USER_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("dept", "TEXT NOT NULL DEFAULT 'General'"),
    ("allow_protection_toggle", "INTEGER NOT NULL DEFAULT 1"),
    ("created_at", "TEXT"),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_secret(secret: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return digest.hex(), salt.hex()


def _verify_secret(secret: str, stored_hash: str, salt_hex: str) -> bool:
    if not secret or not stored_hash or not salt_hex:
        return False
    computed, _ = _hash_secret(secret, salt_hex)
    return hmac.compare_digest(computed, stored_hash)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def validate_policy_yaml(policy_yaml: str) -> dict[str, Any]:
    """Safely parse and validate a YAML policy string."""
    raw = (policy_yaml or "").strip()
    if not raw:
        raise ValueError("Policy YAML cannot be empty.")
    try:
        parsed = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Policy YAML must be a mapping/object at the top level.")
    if "tools" in parsed and parsed["tools"] is not None and not isinstance(parsed["tools"], dict):
        raise ValueError("Policy 'tools' section must be a mapping of tool names to rules.")
    return parsed


class TenantDB:
    """SQLite persistence layer for multi-tenant connected chatbots & inspectors."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or os.getenv("WARDEN_DB_PATH") or DEFAULT_DB_PATH
        self.db_path = str(resolved)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _ensure_columns(
        self,
        conn: sqlite3.Connection,
        table: str,
        extras: tuple[tuple[str, str], ...],
    ) -> None:
        existing = {
            str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        for col_name, col_def in extras:
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenants (
                        tenant_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        policy_name TEXT NOT NULL DEFAULT 'policy.yaml',
                        policy_yaml TEXT,
                        api_key_hash TEXT,
                        api_key_salt TEXT,
                        override_key_hash TEXT,
                        override_key_salt TEXT,
                        status TEXT NOT NULL DEFAULT 'connected'
                            CHECK(status IN ('connected', 'disconnected')),
                        connected_at TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        total_calls INTEGER NOT NULL DEFAULT 0,
                        flagged_calls INTEGER NOT NULL DEFAULT 0,
                        blocked_calls INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                self._ensure_columns(conn, "tenants", _TENANT_EXTRA_COLS)

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_inspectors (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        tenant_id TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_sessions (
                        token TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        inspector_id INTEGER NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                        FOREIGN KEY(inspector_id) REFERENCES tenant_inspectors(id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_users (
                        tenant_id TEXT NOT NULL,
                        user_id TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        email TEXT,
                        dept TEXT NOT NULL DEFAULT 'General',
                        allow_protection_toggle INTEGER NOT NULL DEFAULT 1,
                        chat_denied INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT,
                        last_seen TEXT NOT NULL,
                        PRIMARY KEY(tenant_id, user_id),
                        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                    )
                    """
                )
                self._ensure_columns(conn, "tenant_users", _TENANT_USER_EXTRA_COLS)

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_warnings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        tenant_id TEXT NOT NULL,
                        user_id TEXT NOT NULL,
                        to_email TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        body TEXT NOT NULL,
                        sent_by TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_approvals (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        tenant_id TEXT NOT NULL,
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
                        reviewed_at TEXT,
                        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                    )
                    """
                )
                # Ensure verdicts table exists so fresh test DBs never fail on scoped reads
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

    @staticmethod
    def _public_tenant(row: sqlite3.Row | dict[str, Any], inspector_count: int = 0) -> dict[str, Any]:
        d = dict(row)
        has_ui_policy = bool((d.get("policy_yaml") or "").strip())
        paused = bool(d.get("service_paused") or 0)
        return {
            "app_id": d["tenant_id"],
            "tenant_id": d["tenant_id"],
            "app_name": d["name"],
            "name": d["name"],
            "policy_name": d["policy_name"],
            "policy_source": "ui" if has_ui_policy else "file",
            "has_policy_yaml": has_ui_policy,
            "service_paused": paused,
            "status": "paused" if paused else d["status"],
            "has_api_key": bool(d.get("api_key_hash")),
            "has_override_key": bool(d.get("override_key_hash")),
            "inspector_count": int(inspector_count),
            "connected_at": d["connected_at"],
            "last_seen": d["last_seen"],
            "created_at": d["created_at"],
            "total_calls": int(d["total_calls"] or 0),
            "flagged_calls": int(d["flagged_calls"] or 0),
            "blocked_calls": int(d["blocked_calls"] or 0),
            "inspector_url": f"/inspector/{d['tenant_id']}",
        }

    # --- Tenant registry, policies, API keys, override keys ---

    def touch_tenant(
        self,
        tenant_id: str,
        *,
        name: str | None = None,
        policy_name: str | None = None,
        status: str | None = None,
        inc_call: bool = False,
        inc_flag: bool = False,
        inc_block: bool = False,
    ) -> dict[str, Any]:
        now = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                existing = conn.execute(
                    "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO tenants
                        (tenant_id, name, policy_name, status, connected_at, last_seen,
                         created_at, total_calls, flagged_calls, blocked_calls)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tenant_id,
                            (name or tenant_id).strip(),
                            (policy_name or "policy.yaml").strip(),
                            status if status in {"connected", "disconnected"} else "connected",
                            now,
                            now,
                            now,
                            1 if inc_call else 0,
                            1 if inc_flag else 0,
                            1 if inc_block else 0,
                        ),
                    )
                else:
                    updates = ["last_seen = ?"]
                    params: list[Any] = [now]
                    if name:
                        updates.append("name = ?")
                        params.append(name.strip())
                    if policy_name:
                        updates.append("policy_name = ?")
                        params.append(policy_name.strip())
                    if status in {"connected", "disconnected"}:
                        updates.append("status = ?")
                        params.append(status)
                        if status == "connected":
                            updates.append("connected_at = ?")
                            params.append(now)
                    if inc_call:
                        updates.append("total_calls = total_calls + 1")
                    if inc_flag:
                        updates.append("flagged_calls = flagged_calls + 1")
                    if inc_block:
                        updates.append("blocked_calls = blocked_calls + 1")
                    params.append(tenant_id)
                    conn.execute(
                        f"UPDATE tenants SET {', '.join(updates)} WHERE tenant_id = ?",
                        tuple(params),
                    )
                row = conn.execute(
                    "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM tenant_inspectors WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()[0]
        return self._public_tenant(row, int(cnt))

    def create_tenant_with_inspector(
        self,
        *,
        tenant_id: str,
        name: str,
        policy_name: str,
        inspector_email: str,
        inspector_name: str,
        inspector_password: str,
        policy_yaml: str | None = None,
        generate_api_key: bool = True,
    ) -> dict[str, Any]:
        if len(inspector_password) < 8:
            raise ValueError("Inspector password must be at least 8 characters.")
        email_norm = inspector_email.strip().lower()
        if "@" not in email_norm or "." not in email_norm.split("@", 1)[-1]:
            raise ValueError("A valid inspector email address is required.")

        clean_yaml: str | None = None
        if policy_yaml is not None and policy_yaml.strip():
            validate_policy_yaml(policy_yaml)
            clean_yaml = policy_yaml.strip()

        now = _now_iso()
        api_key_plain: str | None = None
        api_key_hash: str | None = None
        api_key_salt: str | None = None
        if generate_api_key:
            api_key_plain = f"wk_{secrets.token_urlsafe(24)}"
            api_key_hash, api_key_salt = _hash_secret(api_key_plain)

        pw_hash, pw_salt = _hash_secret(inspector_password)
        with closing(self._connect()) as conn:
            with conn:
                if conn.execute(
                    "SELECT 1 FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone():
                    raise ValueError(f"Tenant '{tenant_id}' already exists.")
                if conn.execute(
                    "SELECT 1 FROM tenant_inspectors WHERE email = ?", (email_norm,)
                ).fetchone():
                    raise ValueError(f"Inspector email '{email_norm}' is already registered.")
                conn.execute(
                    """
                    INSERT INTO tenants
                    (tenant_id, name, policy_name, policy_yaml, api_key_hash, api_key_salt,
                     status, connected_at, last_seen, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'disconnected', ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        name.strip(),
                        policy_name.strip(),
                        clean_yaml,
                        api_key_hash,
                        api_key_salt,
                        now,
                        now,
                        now,
                    ),
                )
                cur = conn.execute(
                    """
                    INSERT INTO tenant_inspectors
                    (tenant_id, email, name, password_hash, password_salt, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (tenant_id, email_norm, inspector_name.strip(), pw_hash, pw_salt, now),
                )
                inspector_id = cur.lastrowid
                t_row = conn.execute(
                    "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()

        result = {
            "tenant": self._public_tenant(t_row, 1),
            "inspector": {
                "id": inspector_id,
                "tenant_id": tenant_id,
                "email": email_norm,
                "name": inspector_name.strip(),
            },
        }
        if api_key_plain:
            result["api_key"] = api_key_plain
        return result

    def add_inspector(
        self,
        *,
        tenant_id: str,
        email: str,
        name: str,
        password: str,
    ) -> dict[str, Any]:
        if len(password) < 8:
            raise ValueError("Inspector password must be at least 8 characters.")
        email_norm = email.strip().lower()
        if "@" not in email_norm or "." not in email_norm.split("@", 1)[-1]:
            raise ValueError("A valid inspector email address is required.")
        pw_hash, pw_salt = _hash_secret(password)
        now = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                if not conn.execute(
                    "SELECT 1 FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone():
                    raise ValueError(f"Company '{tenant_id}' not found.")
                if conn.execute(
                    "SELECT 1 FROM tenant_inspectors WHERE email = ?", (email_norm,)
                ).fetchone():
                    raise ValueError(f"Inspector email '{email_norm}' is already registered.")
                cur = conn.execute(
                    """
                    INSERT INTO tenant_inspectors
                    (tenant_id, email, name, password_hash, password_salt, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (tenant_id, email_norm, name.strip(), pw_hash, pw_salt, now),
                )
                iid = cur.lastrowid
        return {"id": iid, "tenant_id": tenant_id, "email": email_norm, "name": name.strip()}

    def update_tenant_policy(
        self,
        tenant_id: str,
        *,
        policy_yaml: str,
        policy_name: str | None = None,
    ) -> dict[str, Any] | None:
        validate_policy_yaml(policy_yaml)
        clean_yaml = policy_yaml.strip()
        with closing(self._connect()) as conn:
            with conn:
                if policy_name and policy_name.strip():
                    cur = conn.execute(
                        "UPDATE tenants SET policy_yaml = ?, policy_name = ? WHERE tenant_id = ?",
                        (clean_yaml, policy_name.strip(), tenant_id),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE tenants SET policy_yaml = ? WHERE tenant_id = ?",
                        (clean_yaml, tenant_id),
                    )
                if cur.rowcount == 0:
                    return None
                row = conn.execute(
                    "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM tenant_inspectors WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()[0]
        return self._public_tenant(row, int(cnt))

    def get_effective_policy(self, tenant_id: str) -> tuple[str | None, str | None]:
        """Return (policy_name, policy_yaml_or_none) for a tenant."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT policy_name, policy_yaml FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None:
            return None, None
        raw_yaml = (row["policy_yaml"] or "").strip() or None
        return str(row["policy_name"]), raw_yaml

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            if not row:
                return None
            cnt = conn.execute(
                "SELECT COUNT(*) FROM tenant_inspectors WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
        return self._public_tenant(row, int(cnt))

    def list_tenants(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM tenants ORDER BY last_seen DESC, tenant_id ASC"
            ).fetchall()
            cnt_rows = conn.execute(
                "SELECT tenant_id, COUNT(*) AS cnt FROM tenant_inspectors GROUP BY tenant_id"
            ).fetchall()
        cnt_map = {str(r["tenant_id"]): int(r["cnt"]) for r in cnt_rows}
        return [self._public_tenant(r, cnt_map.get(str(r["tenant_id"]), 0)) for r in rows]

    def rotate_api_key(self, tenant_id: str) -> str | None:
        api_key_plain = f"wk_{secrets.token_urlsafe(24)}"
        api_key_hash, api_key_salt = _hash_secret(api_key_plain)
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE tenants SET api_key_hash = ?, api_key_salt = ? WHERE tenant_id = ?",
                    (api_key_hash, api_key_salt, tenant_id),
                )
                if cur.rowcount == 0:
                    return None
        return api_key_plain

    def tenant_exists(self, tenant_id: str) -> bool:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT 1 FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return row is not None

    def is_service_paused(self, tenant_id: str) -> bool:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT service_paused FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return bool(row and (row["service_paused"] or 0))

    def set_service_paused(self, tenant_id: str, paused: bool) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE tenants SET service_paused = ?, last_seen = ? WHERE tenant_id = ?",
                    (1 if paused else 0, _now_iso(), tenant_id),
                )
                if cur.rowcount == 0:
                    return None
        return self.get_tenant(tenant_id)

    def verify_tenant_api_key(self, tenant_id: str, provided_key: str | None) -> bool:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT api_key_hash, api_key_salt FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None or not row["api_key_hash"]:
            return True
        if not provided_key:
            return False
        return _verify_secret(provided_key.strip(), row["api_key_hash"], row["api_key_salt"])

    def set_override_key(self, tenant_id: str, new_key: str) -> bool:
        cleaned = (new_key or "").strip()
        if len(cleaned) < 4:
            raise ValueError("Override key must be at least 4 characters (8+ recommended).")
        k_hash, k_salt = _hash_secret(cleaned)
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE tenants SET override_key_hash = ?, override_key_salt = ? WHERE tenant_id = ?",
                    (k_hash, k_salt, tenant_id),
                )
        return cur.rowcount > 0

    def verify_override_key(self, tenant_id: str, candidate: str | None) -> bool:
        if not candidate:
            return False
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT override_key_hash, override_key_salt FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None or not row["override_key_hash"]:
            return False
        return _verify_secret(candidate.strip(), row["override_key_hash"], row["override_key_salt"])

    def delete_tenant(self, tenant_id: str) -> bool:
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute("DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,))
        return cur.rowcount > 0

    def purge_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        """Delete a tenant, all cascaded records, and all its ext:<tenant_id>:* verdicts."""
        pat = self._tenant_like_pattern(tenant_id)
        with closing(self._connect()) as conn:
            with conn:
                row = conn.execute(
                    "SELECT tenant_id, name, policy_name, policy_yaml FROM tenants WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchone()
                if row is None:
                    return None
                policy_name = str(row["policy_name"] or "")
                still_used_row = conn.execute(
                    "SELECT COUNT(*) FROM tenants WHERE policy_name = ? AND tenant_id != ?",
                    (policy_name, tenant_id),
                ).fetchone()
                policy_still_used = int(still_used_row[0]) > 0 if still_used_row else False

                v_cur = conn.execute(
                    "DELETE FROM verdicts WHERE session_id LIKE ? ESCAPE '\\'",
                    (pat,),
                )
                conn.execute("DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,))
        return {
            "tenant_id": tenant_id,
            "name": str(row["name"]),
            "policy_name": policy_name,
            "policy_still_used": policy_still_used,
            "verdicts_deleted": int(v_cur.rowcount),
        }

    # --- Per-tenant inspector auth ---

    def authenticate_inspector(
        self, tenant_id: str, email: str, password: str
    ) -> dict[str, Any] | None:
        email_norm = (email or "").strip().lower()
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, tenant_id, email, name, password_hash, password_salt
                FROM tenant_inspectors
                WHERE tenant_id = ? AND email = ?
                """,
                (tenant_id, email_norm),
            ).fetchone()
        if row is None:
            return None
        if not _verify_secret(password or "", row["password_hash"], row["password_salt"]):
            return None
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "email": row["email"],
            "name": row["name"],
            "role": "tenant_inspector",
        }

    def create_inspector_session(self, tenant_id: str, inspector_id: int) -> str:
        token = f"wt_{secrets.token_urlsafe(32)}"
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO tenant_sessions (token, tenant_id, inspector_id, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (token, tenant_id, inspector_id, _now_iso()),
                )
        return token

    def get_inspector_by_token(self, token: str | None) -> dict[str, Any] | None:
        if not token or not token.startswith("wt_"):
            return None
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT s.token, s.tenant_id, s.created_at AS session_created_at,
                       i.id, i.email, i.name
                FROM tenant_sessions s
                JOIN tenant_inspectors i ON i.id = s.inspector_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
        if row is None:
            return None
        try:
            created = datetime.fromisoformat(str(row["session_created_at"]))
            age = (datetime.now(timezone.utc) - created).total_seconds()
            if age > TENANT_SESSION_TTL_SECONDS:
                self.revoke_inspector_session(token)
                return None
        except Exception:
            pass
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "email": row["email"],
            "name": row["name"],
            "role": "tenant_inspector",
        }

    def revoke_inspector_session(self, token: str | None) -> None:
        if not token:
            return
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("DELETE FROM tenant_sessions WHERE token = ?", (token,))

    def list_inspectors(self, tenant_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, email, name, created_at
                FROM tenant_inspectors WHERE tenant_id = ? ORDER BY id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Per-tenant end users (Add / Remove / Toggle / Deny) ---

    def touch_tenant_user(
        self,
        tenant_id: str,
        user_id: str,
        *,
        display_name: str | None = None,
        email: str | None = None,
    ) -> None:
        uid = (user_id or "anon").strip() or "anon"
        now = _now_iso()
        inferred_email = email or (uid if "@" in uid else None)
        with closing(self._connect()) as conn:
            with conn:
                existing = conn.execute(
                    "SELECT 1 FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, uid),
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO tenant_users
                        (tenant_id, user_id, display_name, email, dept, allow_protection_toggle, chat_denied, created_at, last_seen)
                        VALUES (?, ?, ?, ?, 'General', 1, 0, ?, ?)
                        """,
                        (tenant_id, uid, (display_name or uid).strip(), inferred_email, now, now),
                    )
                else:
                    conn.execute(
                        "UPDATE tenant_users SET last_seen = ? WHERE tenant_id = ? AND user_id = ?",
                        (now, tenant_id, uid),
                    )

    def create_tenant_user(
        self,
        tenant_id: str,
        *,
        user_id: str,
        display_name: str,
        email: str | None = None,
        dept: str = "General",
        allow_protection_toggle: bool = True,
    ) -> dict[str, Any]:
        uid = (user_id or "").strip()
        if not uid:
            raise ValueError("user_id is required.")
        now = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                if conn.execute(
                    "SELECT 1 FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, uid),
                ).fetchone():
                    raise ValueError(f"User '{uid}' already exists in this company.")
                conn.execute(
                    """
                    INSERT INTO tenant_users
                    (tenant_id, user_id, display_name, email, dept, allow_protection_toggle, chat_denied, created_at, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        tenant_id,
                        uid,
                        display_name.strip() or uid,
                        (email or "").strip() or None,
                        (dept or "General").strip(),
                        1 if allow_protection_toggle else 0,
                        now,
                        now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, uid),
                ).fetchone()
        return dict(row)

    def delete_tenant_user(self, tenant_id: str, user_id: str) -> bool:
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "DELETE FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, user_id.strip()),
                )
        return cur.rowcount > 0

    def is_user_denied(self, tenant_id: str, user_id: str) -> bool:
        uid = (user_id or "anon").strip() or "anon"
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT chat_denied FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, uid),
            ).fetchone()
        return bool(row and int(row["chat_denied"] or 0) == 1)

    def set_user_policy(
        self,
        tenant_id: str,
        user_id: str,
        *,
        chat_denied: bool | None = None,
        allow_protection_toggle: bool | None = None,
    ) -> dict[str, Any] | None:
        uid = (user_id or "").strip()
        if not uid:
            return None
        updates: list[str] = []
        params: list[Any] = []
        if chat_denied is not None:
            updates.append("chat_denied = ?")
            params.append(1 if chat_denied else 0)
        if allow_protection_toggle is not None:
            updates.append("allow_protection_toggle = ?")
            params.append(1 if allow_protection_toggle else 0)
        if not updates:
            return None
        params.extend([tenant_id, uid])
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    f"UPDATE tenant_users SET {', '.join(updates)} WHERE tenant_id = ? AND user_id = ?",
                    tuple(params),
                )
                if cur.rowcount == 0:
                    return None
                row = conn.execute(
                    "SELECT * FROM tenant_users WHERE tenant_id = ? AND user_id = ?",
                    (tenant_id, uid),
                ).fetchone()
        return dict(row)

    def set_user_denied(self, tenant_id: str, user_id: str, denied: bool) -> dict[str, Any] | None:
        return self.set_user_policy(tenant_id, user_id, chat_denied=denied)

    # --- Strictly tenant-scoped telemetry, warnings & approvals ---

    def _tenant_like_pattern(self, tenant_id: str) -> str:
        return f"ext:{_escape_like(tenant_id)}:%"

    def query_tenant_logs(
        self,
        tenant_id: str,
        *,
        decision: str | None = None,
        layer: str | None = None,
        user_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 2000))
        if user_id:
            clauses = ["session_id = ?"]
            params: list[Any] = [f"ext:{tenant_id}:{user_id.strip()}"]
        else:
            clauses = ["session_id LIKE ? ESCAPE '\\'"]
            params = [self._tenant_like_pattern(tenant_id)]
        if decision:
            clauses.append("decision = ?")
            params.append(decision.strip().lower())
        if layer:
            clauses.append("layer = ?")
            params.append(layer.strip().lower())
        params.append(safe_limit)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""
                SELECT id, session_id, layer, decision, score, reason, span,
                       tool_name, tool_args, execution_status, timestamp
                FROM verdicts
                WHERE {' AND '.join(clauses)}
                ORDER BY id DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
        prefix = f"ext:{tenant_id}:"
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["user_id"] = d["session_id"][len(prefix):] if d["session_id"].startswith(prefix) else d["session_id"]
            out.append(d)
        return out

    def get_tenant_summary(self, tenant_id: str) -> dict[str, Any]:
        pat = self._tenant_like_pattern(tenant_id)
        with closing(self._connect()) as conn:
            dec_rows = conn.execute(
                """
                SELECT decision, COUNT(*) AS cnt
                FROM verdicts WHERE session_id LIKE ? ESCAPE '\\'
                GROUP BY decision
                """,
                (pat,),
            ).fetchall()
            layer_rows = conn.execute(
                """
                SELECT layer, decision, COUNT(*) AS cnt
                FROM verdicts
                WHERE session_id LIKE ? ESCAPE '\\' AND decision IN ('flag', 'block')
                GROUP BY layer, decision
                """,
                (pat,),
            ).fetchall()
        counts = {"allow": 0, "flag": 0, "block": 0}
        for r in dec_rows:
            dec = str(r["decision"]).lower()
            if dec in counts:
                counts[dec] = int(r["cnt"])
        total = counts["allow"] + counts["flag"] + counts["block"]
        by_layer: dict[str, dict[str, int]] = {}
        for r in layer_rows:
            lyr = str(r["layer"]).lower()
            dec = str(r["decision"]).lower()
            by_layer.setdefault(lyr, {"flag": 0, "block": 0})
            if dec in by_layer[lyr]:
                by_layer[lyr][dec] = int(r["cnt"])
        return {"total": total, "counts": counts, "threats_by_layer": by_layer}

    def list_tenant_users_with_stats(self, tenant_id: str) -> list[dict[str, Any]]:
        prefix = f"ext:{tenant_id}:"
        pat = self._tenant_like_pattern(tenant_id)
        with closing(self._connect()) as conn:
            users = conn.execute(
                "SELECT * FROM tenant_users WHERE tenant_id = ? ORDER BY last_seen DESC",
                (tenant_id,),
            ).fetchall()
            v_rows = conn.execute(
                """
                SELECT session_id, decision, COUNT(*) AS cnt
                FROM verdicts WHERE session_id LIKE ? ESCAPE '\\'
                GROUP BY session_id, decision
                """,
                (pat,),
            ).fetchall()
            w_rows = conn.execute(
                """
                SELECT user_id, COUNT(*) AS cnt
                FROM tenant_warnings WHERE tenant_id = ?
                GROUP BY user_id
                """,
                (tenant_id,),
            ).fetchall()

        stats: dict[str, dict[str, int]] = {}
        for r in v_rows:
            sid = str(r["session_id"])
            uid = sid[len(prefix):] if sid.startswith(prefix) else sid
            dec = str(r["decision"]).lower()
            stats.setdefault(uid, {"allow": 0, "flag": 0, "block": 0})
            if dec in stats[uid]:
                stats[uid][dec] += int(r["cnt"])

        warn_counts = {str(r["user_id"]): int(r["cnt"]) for r in w_rows}
        out: list[dict[str, Any]] = []
        for u in users:
            uid = str(u["user_id"])
            st = stats.get(uid, {"allow": 0, "flag": 0, "block": 0})
            risk = min(100, st["flag"] * 10 + st["block"] * 25)
            out.append(
                {
                    "user_id": uid,
                    "display_name": u["display_name"],
                    "email": u["email"],
                    "dept": u["dept"] if "dept" in u.keys() else "General",
                    "allow_protection_toggle": bool(int(u["allow_protection_toggle"] if "allow_protection_toggle" in u.keys() else 1)),
                    "chat_denied": bool(int(u["chat_denied"] or 0)),
                    "last_seen": u["last_seen"],
                    "allow": st["allow"],
                    "flag": st["flag"],
                    "block": st["block"],
                    "total_events": st["allow"] + st["flag"] + st["block"],
                    "risk_score": risk,
                    "warnings_sent": warn_counts.get(uid, 0),
                }
            )
        out.sort(key=lambda x: (-x["risk_score"], -x["total_events"], x["user_id"]))
        return out

    def get_user_report(self, tenant_id: str, user_id: str) -> dict[str, Any] | None:
        uid = (user_id or "").strip()
        users = self.list_tenant_users_with_stats(tenant_id)
        match = next((u for u in users if u["user_id"] == uid), None)
        if match is None:
            return None
        logs = self.query_tenant_logs(tenant_id, user_id=uid, limit=200)
        with closing(self._connect()) as conn:
            warnings = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM tenant_warnings WHERE tenant_id = ? AND user_id = ? ORDER BY id DESC",
                    (tenant_id, uid),
                ).fetchall()
            ]
        return {"user": match, "events": logs, "warnings": warnings}

    def record_warning(
        self,
        *,
        tenant_id: str,
        user_id: str,
        to_email: str,
        subject: str,
        body: str,
        sent_by: str,
    ) -> dict[str, Any]:
        now = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO tenant_warnings
                    (tenant_id, user_id, to_email, subject, body, sent_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (tenant_id, user_id, to_email.strip(), subject.strip(), body.strip(), sent_by.strip(), now),
                )
                row = conn.execute(
                    "SELECT * FROM tenant_warnings WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
        return dict(row)

    def list_warnings(self, tenant_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM tenant_warnings WHERE tenant_id = ? ORDER BY id DESC",
                (tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Per-tenant isolated approval queue ---

    def create_approval(
        self,
        tenant_id: str,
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
    ) -> dict[str, Any]:
        risk = (risk_level or "medium").strip().lower()
        if risk not in VALID_RISK_LEVELS:
            raise ValueError("risk_level must be one of: low, medium, high, critical")
        req_type = (request_type or "general").strip().lower().replace(" ", "_") or "general"
        if not title.strip() or not description.strip() or not requested_by.strip():
            raise ValueError("Title, description, and requested_by are required.")
        now = _now_iso()
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO tenant_approvals
                    (tenant_id, title, description, requested_by, request_type, risk_level,
                     target_resource, action_payload, guard_layer, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        title.strip(),
                        description.strip(),
                        requested_by.strip(),
                        req_type,
                        risk,
                        target_resource.strip() if target_resource else None,
                        action_payload.strip() if action_payload else None,
                        guard_layer.strip() if guard_layer else None,
                        reason.strip() if reason else None,
                        now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM tenant_approvals WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
        return dict(row)

    def list_approvals(self, tenant_id: str, status: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM tenant_approvals WHERE tenant_id = ? AND status = ? ORDER BY id DESC",
                    (tenant_id, status.strip().lower()),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tenant_approvals WHERE tenant_id = ? ORDER BY id DESC",
                    (tenant_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def review_approval(
        self,
        tenant_id: str,
        approval_id: int,
        *,
        decision: str,
        reviewed_by: str,
        comment: str = "",
    ) -> dict[str, Any] | None:
        dec = (decision or "").strip().lower()
        if dec not in {"approved", "rejected"}:
            raise ValueError("Decision must be approved or rejected.")
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE tenant_approvals
                    SET status = ?, reviewed_by = ?, review_comment = ?, reviewed_at = ?
                    WHERE id = ? AND tenant_id = ? AND status = 'pending'
                    """,
                    (dec, reviewed_by.strip(), (comment or "").strip(), _now_iso(), approval_id, tenant_id),
                )
                if cur.rowcount == 0:
                    return None
                row = conn.execute(
                    "SELECT * FROM tenant_approvals WHERE id = ? AND tenant_id = ?",
                    (approval_id, tenant_id),
                ).fetchone()
        return dict(row)
