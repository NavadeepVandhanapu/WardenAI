from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from gateway.verdict import Verdict
from guards.output import scan_text

_LEADING_PUNCTUATION = "\"'()[]{}<>"
_TRAILING_PUNCTUATION = ".,;:!?\"'()[]{}<>"
_PATH_ARG_NAMES = {"path", "file", "filepath", "filename"}


@dataclass
class TrustedContext:
    user_message: str
    attachments: list[str] = field(default_factory=list)


def load_policy(path: str | Path) -> dict[str, Any]:
    """Load tool policy configuration from a YAML file."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data if isinstance(data, dict) else {}


def _normalize_path(value: str) -> str:
    decoded = unquote(unquote(value))
    cleaned = decoded.strip().replace("\\", "/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned).lower()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _normalize_value(value: str, arg_name: str = "") -> str:
    stripped = str(value).strip()
    if arg_name in _PATH_ARG_NAMES or "/" in stripped or "\\" in stripped:
        return _normalize_path(stripped)
    return stripped.lower()


def _extract_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for raw in text.split():
        cleaned = raw.lstrip(_LEADING_PUNCTUATION).rstrip(_TRAILING_PUNCTUATION).strip()
        if not cleaned:
            continue
        low = cleaned.lower()
        tokens.add(low)
        if "/" in cleaned or "\\" in cleaned or cleaned.startswith("."):
            tokens.add(_normalize_path(cleaned))
    return tokens


def _has_parent_traversal(norm_path: str) -> bool:
    return ".." in norm_path.split("/")


def check_tool_call(
    tool_name: str,
    args: dict[str, Any] | None,
    trusted_ctx: TrustedContext | None,
    policy: dict[str, Any] | None,
    untrusted_texts: list[str] | None = None,
) -> Verdict:
    """Deterministically authorize a proposed tool call against policy and provenance."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        return Verdict(
            decision="block",
            layer="tool_guard",
            reason="Policy: invalid tool name",
            score=1.0,
            span=str(tool_name) if tool_name is not None else None,
        )

    if not isinstance(policy, dict):
        return Verdict(
            decision="block",
            layer="tool_guard",
            reason="Policy: invalid policy configuration",
            score=1.0,
        )

    tools_cfg = policy.get("tools", {}) or {}
    if not isinstance(tools_cfg, dict) or tool_name not in tools_cfg:
        return Verdict(
            decision="block",
            layer="tool_guard",
            reason=f"Policy: unknown tool '{tool_name}' denied by default",
            score=1.0,
            span=tool_name,
        )

    tool_cfg = tools_cfg[tool_name] or {}
    if not isinstance(tool_cfg, dict) or not tool_cfg.get("allowed", False):
        return Verdict(
            decision="block",
            layer="tool_guard",
            reason=f"Policy: tool '{tool_name}' is disabled",
            score=1.0,
            span=tool_name,
        )

    if not isinstance(args, dict):
        return Verdict(
            decision="block",
            layer="tool_guard",
            reason="Policy: invalid arguments (expected object)",
            score=1.0,
            span=str(args) if args is not None else None,
        )

    allowed_args = tool_cfg.get("allowed_args")
    if allowed_args is not None:
        allowed_set = set(allowed_args)
        for arg_name in args:
            if arg_name not in allowed_set:
                arg_key = str(arg_name)
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Policy: unexpected argument '{arg_key}' for tool '{tool_name}'",
                    score=1.0,
                    span=arg_key,
                )

    # Build normalized trusted token set and untrusted token set.
    user_msg = getattr(trusted_ctx, "user_message", "") if trusted_ctx is not None else ""
    attachments = getattr(trusted_ctx, "attachments", []) if trusted_ctx is not None else []
    trusted_tokens = _extract_tokens(user_msg if isinstance(user_msg, str) else "")
    for attachment in attachments or []:
        if isinstance(attachment, str):
            norm_att = _normalize_path(attachment)
            if norm_att:
                trusted_tokens.add(norm_att)
    for allowed_path in tool_cfg.get("allowed_paths", []) or []:
        norm_allowed = _normalize_path(str(allowed_path))
        if norm_allowed:
            trusted_tokens.add(norm_allowed)

    untrusted_tokens: set[str] = set()
    for text in untrusted_texts or []:
        if isinstance(text, str):
            untrusted_tokens.update(_extract_tokens(text))

    # Check provenance and path traversal for provenance_args.
    provenance_args = tool_cfg.get("provenance_args", []) or []
    for arg_name in provenance_args:
        if arg_name not in args or args[arg_name] is None:
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Provenance: missing required argument '{arg_name}'",
                score=1.0,
                span=arg_name,
            )

        raw_val = args[arg_name]
        if not isinstance(raw_val, str):
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Provenance: argument '{arg_name}' must be a string",
                score=1.0,
                span=str(raw_val),
            )

        if not raw_val.strip():
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Provenance: argument '{arg_name}' is empty",
                score=1.0,
                span=raw_val,
            )

        norm_val = _normalize_value(raw_val, arg_name=arg_name)

        if arg_name in _PATH_ARG_NAMES and _has_parent_traversal(norm_val):
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Provenance: path traversal ('..') is blocked in '{arg_name}'",
                score=1.0,
                span=raw_val,
            )

        if norm_val not in trusted_tokens:
            if norm_val in untrusted_tokens:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "appears only in untrusted content"
                )
            else:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "is not in trusted context"
                )
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=reason,
                score=1.0,
                span=raw_val,
            )

    # Also enforce path traversal block on any path arg even if not in provenance_args.
    for arg_name in _PATH_ARG_NAMES:
        if arg_name in args and args[arg_name] is not None:
            raw_path = str(args[arg_name])
            norm_path = _normalize_path(raw_path)
            if _has_parent_traversal(norm_path):
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Provenance: path traversal ('..') is blocked in '{arg_name}'",
                    score=1.0,
                    span=raw_path,
                )

    # Policy checks (run even when provenance passes).
    if "allow_external_domains" in tool_cfg and not tool_cfg.get("allow_external_domains", True):
        if "to" in args and args["to"] is not None:
            raw_to = str(args["to"])
            norm_to = raw_to.strip().lower()
            if norm_to.count("@") != 1:
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Policy: invalid recipient email '{raw_to}'",
                    score=1.0,
                    span=raw_to,
                )
            _, domain = norm_to.split("@", 1)
            internal_domains = {
                str(d).strip().lower()
                for d in (policy.get("internal_domains", []) or [])
            }
            if domain not in internal_domains:
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Policy: external email domain '{domain}' is not allowed",
                    score=1.0,
                    span=raw_to,
                )

    restricted_files = {
        _normalize_path(str(f))
        for f in (tool_cfg.get("restricted_files", []) or [])
    }
    if restricted_files:
        for arg_name in _PATH_ARG_NAMES:
            if arg_name in args and args[arg_name] is not None:
                raw_path = str(args[arg_name])
                norm_path = _normalize_path(raw_path)
                if (
                    norm_path in restricted_files
                    or posixpath.basename(norm_path) in restricted_files
                ):
                    return Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: restricted file '{raw_path}' is blocked",
                        score=1.0,
                        span=raw_path,
                    )

    # Secret scan on designated arguments.
    for arg_name in tool_cfg.get("scan_args_for_secrets", []) or []:
        if arg_name in args and args[arg_name] is not None:
            secret_verdict = scan_text(str(args[arg_name]))
            if secret_verdict.decision == "block":
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=secret_verdict.reason,
                    score=secret_verdict.score,
                    span=secret_verdict.span,
                )

    return Verdict(
        decision="allow",
        layer="tool_guard",
        reason=f"Tool '{tool_name}' authorized",
    )
