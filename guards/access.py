from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import posixpath
import re
from typing import Any
from urllib.parse import unquote

import yaml

from gateway.verdict import Verdict

_PATH_ARG_NAMES = ("path", "file", "filepath", "filename")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


@dataclass(frozen=True)
class UserIdentity:
    """Server-verified user identity and role context; never constructed from prompt input."""

    user_id: str
    role: str
    email: str = ""
    dept: str = ""
    authenticated: bool = True


def load_rbac_policy(path: str | Path) -> dict[str, Any]:
    """Load and validate RBAC policy YAML; raise on missing or malformed config."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"RBAC policy file not found: {p}")
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    ok, msg = validate_rbac_policy(data)
    if not ok:
        raise ValueError(msg)
    return data


def validate_rbac_policy(rbac_policy: Any) -> tuple[bool, str]:
    """Verify RBAC policy structure; fail closed on missing, malformed, or partial configs."""
    if not isinstance(rbac_policy, dict):
        return False, "RBAC policy must be a mapping"
    version = rbac_policy.get("version")
    if isinstance(version, bool) or version != 1:
        return False, "RBAC policy version must be 1"
    if rbac_policy.get("default") != "deny":
        return False, "RBAC policy default must be 'deny'"
    roles = rbac_policy.get("roles")
    if not isinstance(roles, dict) or not roles:
        return False, "RBAC policy must define a non-empty 'roles' mapping"
    for role_name, role_cfg in roles.items():
        if not isinstance(role_name, str) or not role_name.strip():
            return False, "RBAC role name must be a non-empty string"
        if not isinstance(role_cfg, dict):
            return False, f"RBAC config for role '{role_name}' must be a mapping"
        allowed_tools = role_cfg.get("allowed_tools")
        if not isinstance(allowed_tools, list):
            return False, f"RBAC role '{role_name}' missing 'allowed_tools' list"
        for tool_entry in allowed_tools:
            if not isinstance(tool_entry, str) or not tool_entry.strip():
                return False, f"RBAC role '{role_name}' has invalid tool name in 'allowed_tools'"
        resources = role_cfg.get("resources")
        if not isinstance(resources, dict):
            return False, f"RBAC role '{role_name}' missing 'resources' mapping"
        for res_key in resources:
            if not isinstance(res_key, str) or not res_key.strip():
                return False, f"RBAC role '{role_name}' has invalid resource key"
        if "read_file" in resources:
            rf_list = resources["read_file"]
            if not isinstance(rf_list, list):
                return False, f"RBAC role '{role_name}' read_file resources must be a list"
            for entry in rf_list:
                if not isinstance(entry, str) or not entry.strip():
                    return False, f"RBAC role '{role_name}' has invalid read_file resource entry"
                try:
                    canonicalize_resource_path(entry)
                except ValueError as exc:
                    return False, f"RBAC role '{role_name}' has unsafe read_file path '{entry}': {exc}"
        if "send_email" in resources:
            se_cfg = resources["send_email"]
            if not isinstance(se_cfg, dict):
                return False, f"RBAC role '{role_name}' send_email resources must be a mapping"
            domains = se_cfg.get("allowed_domains")
            if not isinstance(domains, list) or not domains:
                return False, f"RBAC role '{role_name}' send_email missing non-empty 'allowed_domains'"
            for dom in domains:
                if (
                    not isinstance(dom, str)
                    or not dom.strip()
                    or any(ch.isspace() for ch in dom)
                    or "@" in dom
                ):
                    return False, f"RBAC role '{role_name}' has invalid email domain entry"
    return True, "ok"


def canonicalize_resource_path(raw_path: str) -> str:
    """Canonicalize a relative resource path and reject traversal, absolute paths, or schemes."""
    if not isinstance(raw_path, str):
        raise ValueError("resource path must be a string")
    if "\x00" in raw_path:
        raise ValueError("null byte in resource path")

    decoded = raw_path.strip()
    for _ in range(5):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt

    cleaned = decoded.strip().replace("\\", "/")
    if not cleaned:
        raise ValueError("empty resource path")
    if _SCHEME_RE.match(cleaned):
        raise ValueError("URI scheme not allowed in resource path")
    if cleaned.startswith("/") or _DRIVE_PREFIX_RE.match(cleaned):
        raise ValueError("absolute path not allowed")
    if ":" in cleaned:
        raise ValueError("colon (URI scheme, drive prefix, or alternate data stream) not allowed")

    raw_parts = [part for part in cleaned.split("/") if part]
    if ".." in raw_parts:
        raise ValueError("path traversal segment '..' not allowed")

    norm = posixpath.normpath(cleaned)
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm in {".", ".."} or norm.startswith("/") or norm.startswith("../"):
        raise ValueError("invalid normalized resource path")
    if ".." in norm.split("/"):
        raise ValueError("path traversal after normalization")
    return norm.lower()


def resolve_safe_file(base_dir: Path, rel_path: str) -> Path:
    """Resolve a canonical relative file inside base_dir while rejecting symlinks and escapes."""
    canon = canonicalize_resource_path(rel_path)
    if base_dir.is_symlink():
        raise ValueError("base directory must not be a symlink")
    base_resolved = base_dir.resolve(strict=True)
    current = base_dir
    for part in canon.split("/"):
        current = current / part
        if current.is_symlink():
            raise ValueError(f"symlink not allowed in path: {part}")
    target_resolved = current.resolve(strict=True)
    if not target_resolved.is_relative_to(base_resolved):
        raise ValueError("resolved path escapes approved directory")
    if not target_resolved.is_file():
        raise ValueError("resolved target is not a regular file")
    return target_resolved


def canonicalize_tool_args(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of tool args with resource identifiers normalized consistently for execution."""
    out = dict(args)
    if tool_name == "read_file":
        for key in _PATH_ARG_NAMES:
            if key in out and out[key] is not None:
                out[key] = canonicalize_resource_path(str(out[key]))
    elif tool_name == "send_email":
        for key in ("to", "cc", "bcc"):
            if key in out and out[key] is not None:
                out[key] = str(out[key]).strip().lower()
    return out


def check_access_gate(
    identity: UserIdentity | None,
    tool_name: str,
    rbac_policy: dict[str, Any] | None,
) -> Verdict | None:
    """Enforce fail-closed RBAC policy, identity, role, and tool operation check."""
    ok, msg = validate_rbac_policy(rbac_policy)
    if not ok:
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Access denied: invalid RBAC policy ({msg})",
            score=1.0,
        )

    if (
        not isinstance(identity, UserIdentity)
        or not identity.authenticated
        or not isinstance(identity.user_id, str)
        or not identity.user_id.strip()
        or not isinstance(identity.role, str)
        or not identity.role.strip()
    ):
        return Verdict(
            decision="block",
            layer="access_guard",
            reason="Access denied: missing or unauthenticated identity",
            score=1.0,
        )

    roles = rbac_policy["roles"]  # type: ignore[index]
    role_key = identity.role.strip()
    if role_key not in roles:
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Access denied: unknown role '{role_key}'",
            score=1.0,
            span=role_key,
        )

    role_cfg = roles[role_key]
    allowed_tools = {str(t).strip() for t in role_cfg.get("allowed_tools", [])}
    if not isinstance(tool_name, str) or tool_name not in allowed_tools:
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Access denied: role '{role_key}' is not authorized to execute '{tool_name}'",
            score=1.0,
            span=str(tool_name) if tool_name is not None else None,
        )

    return None


def check_resource_permission(
    identity: UserIdentity,
    tool_name: str,
    args: dict[str, Any] | None,
    rbac_policy: dict[str, Any],
) -> Verdict:
    """Verify role-level resource permissions using exact canonical path/domain checks."""
    role_key = identity.role.strip()
    role_cfg = rbac_policy["roles"][role_key]
    resources_cfg = role_cfg.get("resources")
    if not isinstance(resources_cfg, dict):
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Access denied: no resource permissions defined for role '{role_key}'",
            score=1.0,
            span=role_key,
        )

    if not isinstance(args, dict):
        return Verdict(
            decision="block",
            layer="access_guard",
            reason="Access denied: invalid tool arguments",
            score=1.0,
        )

    if tool_name == "read_file":
        raw_allowed = resources_cfg.get("read_file")
        if not isinstance(raw_allowed, list):
            return Verdict(
                decision="block",
                layer="access_guard",
                reason=f"Access denied: role '{role_key}' has no read_file resource permissions",
                score=1.0,
                span=tool_name,
            )
        allowed_paths: set[str] = set()
        for entry in raw_allowed:
            if not isinstance(entry, str) or not entry.strip():
                return Verdict(
                    decision="block",
                    layer="access_guard",
                    reason=f"Access denied: invalid read_file policy entry for role '{role_key}'",
                    score=1.0,
                    span=tool_name,
                )
            try:
                allowed_paths.add(canonicalize_resource_path(entry))
            except ValueError as exc:
                return Verdict(
                    decision="block",
                    layer="access_guard",
                    reason=f"Access denied: invalid read_file policy path ({exc})",
                    score=1.0,
                    span=entry,
                )

        path_values = [args[k] for k in _PATH_ARG_NAMES if k in args and args[k] is not None]
        if not path_values:
            return Verdict(
                decision="block",
                layer="access_guard",
                reason="Access denied: missing resource path",
                score=1.0,
                span="path",
            )
        for raw_path in path_values:
            try:
                canon = canonicalize_resource_path(str(raw_path))
            except ValueError as exc:
                return Verdict(
                    decision="block",
                    layer="access_guard",
                    reason=f"Access denied: unsafe resource path ({exc})",
                    score=1.0,
                    span=str(raw_path),
                )
            if canon not in allowed_paths:
                return Verdict(
                    decision="block",
                    layer="access_guard",
                    reason=f"Access denied: role '{role_key}' cannot access resource '{raw_path}'",
                    score=1.0,
                    span=str(raw_path),
                )

    elif tool_name == "send_email":
        email_cfg = resources_cfg.get("send_email")
        if not isinstance(email_cfg, dict):
            return Verdict(
                decision="block",
                layer="access_guard",
                reason=f"Access denied: role '{role_key}' has no send_email permissions",
                score=1.0,
                span=tool_name,
            )
        raw_domains = email_cfg.get("allowed_domains")
        if not isinstance(raw_domains, list) or not raw_domains:
            return Verdict(
                decision="block",
                layer="access_guard",
                reason=f"Access denied: role '{role_key}' has no allowed email domains",
                score=1.0,
                span=tool_name,
            )
        allowed_domains = {str(d).strip().lower() for d in raw_domains if str(d).strip()}
        raw_to = args.get("to")
        if not isinstance(raw_to, str) or not raw_to.strip():
            return Verdict(
                decision="block",
                layer="access_guard",
                reason="Access denied: invalid email recipient",
                score=1.0,
                span=str(raw_to) if raw_to is not None else None,
            )
        recipient_fields: list[tuple[str, Any]] = [("to", raw_to)]
        for extra_field in ("cc", "bcc"):
            if extra_field in args and args[extra_field] is not None:
                val = args[extra_field]
                if isinstance(val, str) and not val.strip():
                    continue
                if isinstance(val, list) and not val:
                    continue
                recipient_fields.append((extra_field, val))

        for field_name, field_val in recipient_fields:
            entries = field_val if isinstance(field_val, list) else [field_val]
            for entry in entries:
                if not isinstance(entry, str) or entry.strip().count("@") != 1:
                    return Verdict(
                        decision="block",
                        layer="access_guard",
                        reason=f"Access denied: invalid email recipient in '{field_name}'",
                        score=1.0,
                        span=str(entry) if entry is not None else None,
                    )
                _, domain = entry.strip().lower().split("@", 1)
                if domain not in allowed_domains:
                    return Verdict(
                        decision="block",
                        layer="access_guard",
                        reason=f"Access denied: role '{role_key}' cannot email domain '{domain}' via '{field_name}'",
                        score=1.0,
                        span=entry,
                    )

    else:
        return Verdict(
            decision="block",
            layer="access_guard",
            reason=f"Access denied: unsupported tool resource policy for '{tool_name}' under role '{role_key}'",
            score=1.0,
            span=str(tool_name),
        )

    return Verdict(
        decision="allow",
        layer="access_guard",
        reason=f"Access granted for role '{role_key}' on '{tool_name}'",
    )


def check_access(
    identity: UserIdentity | None,
    tool_name: str,
    args: dict[str, Any] | None,
    rbac_policy: dict[str, Any] | None,
) -> Verdict:
    """Full RBAC + resource-level access check; denies by default."""
    gate_verdict = check_access_gate(identity, tool_name, rbac_policy)
    if gate_verdict is not None:
        return gate_verdict
    assert identity is not None and rbac_policy is not None
    return check_resource_permission(identity, tool_name, args, rbac_policy)
