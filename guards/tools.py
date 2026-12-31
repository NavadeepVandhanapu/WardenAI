from __future__ import annotations

import math
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import yaml

from gateway.verdict import Verdict
from guards.access import UserIdentity, check_access_gate, check_resource_permission
from guards.dlp import scan_pii
from guards.output import scan_text

_LEADING_PUNCTUATION = "\"'()[]{}<>"
_TRAILING_PUNCTUATION = ".,;:!?\"'()[]{}<>"
_PATH_ARG_NAMES = {"path", "file", "filepath", "filename"}
_EMAIL_URL_ARGS = ("subject", "body")
_URL_RE = re.compile(
    r"(?:"
    r"https?://[^\s<>\"')\]}]+"
    r"|(?<![A-Za-z0-9:/])//(?:localhost|\[[^\s<>\"')\]}]*\]?|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?(?:/[^\s<>\"')\]}]*)?(?:\?[^\s<>\"')\]}]*)?(?:#[^\s<>\"')\]}]*)?"
    r"|(?<![A-Za-z0-9.@:/-])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d+)?(?:/[^\s<>\"')\]}]*)?(?:\?[^\s<>\"')\]}]*)?(?:#[^\s<>\"')\]}]*)?"
    r")",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(r"[!?]+(?=\s|$)|\.(?=\s|$)|;|\r?\n|\bbut\b", re.IGNORECASE)
_NEGATION_RE = re.compile(r"\b(?:do\s+not|don'?t|never|not|mat|nahi)\b", re.IGNORECASE)
_APOSTROPHE_TRANS = str.maketrans({"\u2018": "'", "\u2019": "'", "\u02bc": "'"})


@dataclass
class TrustedContext:
    user_message: str
    attachments: list[str] = field(default_factory=list)
    identity: UserIdentity | None = None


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


def _normalize_for_url_scan(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return "".join(
        ch
        for ch in nfkc
        if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in {"Cf", "Cc"}
    )


def _extract_urls(text: str) -> list[str]:
    normalized = _normalize_for_url_scan(text)
    urls: list[str] = []
    for match in _URL_RE.finditer(normalized):
        cleaned = match.group(0).rstrip(".,;:!?")
        if cleaned:
            urls.append(cleaned)
    return urls


def _parse_url_parts(raw_url: str) -> tuple[str, str]:
    """Return (hostname_lower, canonical_url_for_exact_match); raise ValueError if malformed."""
    cleaned = raw_url.strip().rstrip(".,;:!?")
    low = cleaned.lower()
    if low.startswith("http://") or low.startswith("https://"):
        parsed = urlparse(cleaned)
        _ = parsed.port
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("missing host")
        scheme = parsed.scheme.lower()
        netloc = f"{scheme}://{parsed.netloc.lower()}"
        tail = cleaned[len(f"{parsed.scheme}://{parsed.netloc}") :]
        return host, f"{netloc}{tail}"

    if low.startswith("//"):
        parsed = urlparse(f"https:{cleaned}")
        _ = parsed.port
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("missing host")
        tail = cleaned[2 + len(parsed.netloc) :]
        return host, f"//{parsed.netloc.lower()}{tail}"

    parsed = urlparse(f"https://{cleaned}")
    _ = parsed.port
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("missing host")
    tail = cleaned[len(parsed.netloc) :]
    return host, f"{parsed.netloc.lower()}{tail}"


def _split_user_clauses(user_message: str) -> tuple[list[str], list[str]]:
    """Split user_message into (positive_clauses, negated_clauses) without splitting commas/emails/filenames."""
    normalized = _normalize_for_url_scan(user_message).translate(_APOSTROPHE_TRANS)
    positive: list[str] = []
    negated: list[str] = []
    for clause in _CLAUSE_SPLIT_RE.split(normalized):
        chunk = clause.strip()
        if not chunk:
            continue
        if _NEGATION_RE.search(chunk):
            negated.append(chunk)
        else:
            positive.append(chunk)
    return positive, negated


def _extract_trusted_urls(user_message: str) -> set[str]:
    positive_clauses, negated_clauses = _split_user_clauses(user_message)
    trusted: set[str] = set()
    for clause in positive_clauses:
        for raw_url in _extract_urls(clause):
            try:
                _, canonical = _parse_url_parts(raw_url)
            except ValueError:
                continue
            trusted.add(canonical)

    negated_urls: set[str] = set()
    for clause in negated_clauses:
        for raw_url in _extract_urls(clause):
            try:
                _, canonical = _parse_url_parts(raw_url)
            except ValueError:
                continue
            negated_urls.add(canonical)

    return trusted - negated_urls


def _check_urls_in_args(
    args: dict[str, Any],
    user_message: str,
    internal_domains: set[str],
    arg_names: tuple[str, ...] | list[str],
    *,
    trust_user_urls: bool = True,
) -> Verdict | None:
    trusted_urls = _extract_trusted_urls(user_message) if trust_user_urls else set()
    for arg_name in arg_names:
        if arg_name not in args or args[arg_name] is None:
            continue
        raw_text = str(args[arg_name])
        for raw_url in _extract_urls(raw_text):
            try:
                host, canonical = _parse_url_parts(raw_url)
            except ValueError:
                return Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Policy: malformed URL in '{arg_name}'",
                    score=1.0,
                    span=raw_url,
                )
            if host in internal_domains:
                continue
            if canonical in trusted_urls:
                continue
            return Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Policy: external URL '{raw_url}' in '{arg_name}' is not allowed",
                score=1.0,
                span=raw_url,
            )
    return None


def _check_email_urls(
    args: dict[str, Any],
    user_message: str,
    internal_domains: set[str],
) -> Verdict | None:
    return _check_urls_in_args(args, user_message, internal_domains, _EMAIL_URL_ARGS)


def _resolve_aliases(
    positive_clauses: list[str],
    negated_clauses: list[str],
    aliases_cfg: dict[str, Any],
) -> tuple[set[str], set[str]]:
    """Resolve explicit alias phrases in trusted user clauses, excluding negated clauses.

    Uses boundary checks that avoid matching inside email addresses, domains, or identifiers
    (e.g., 'notmanager@company.com' or 'manager@evil.com' never activate 'manager').
    """
    pos_tokens: set[str] = set()
    neg_tokens: set[str] = set()
    if not isinstance(aliases_cfg, dict) or not aliases_cfg:
        return pos_tokens, neg_tokens

    pos_text = "\n".join(positive_clauses).lower()
    neg_text = "\n".join(negated_clauses).lower()
    for raw_alias, raw_target in aliases_cfg.items():
        alias = str(raw_alias).strip().lower()
        if not alias:
            continue
        pattern = re.compile(
            r"(?<![a-z0-9_@.-])" + re.escape(alias) + r"(?![a-z0-9_@.-])",
            re.IGNORECASE,
        )
        targets = raw_target if isinstance(raw_target, list) else [raw_target]
        norm_targets = {str(t).strip().lower() for t in targets if str(t).strip()}
        if not norm_targets:
            continue
        if pos_text and pattern.search(pos_text):
            pos_tokens.update(norm_targets)
        if neg_text and pattern.search(neg_text):
            neg_tokens.update(norm_targets)
    return pos_tokens - neg_tokens, neg_tokens


def _parse_finite_number(raw: Any) -> float | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) else None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            val = float(s)
        except ValueError:
            return None
        return val if math.isfinite(val) else None
    return None


def evaluate_tool_call(
    tool_name: str,
    args: dict[str, Any] | None,
    trusted_ctx: TrustedContext | None,
    policy: dict[str, Any] | None,
    untrusted_texts: list[str] | None = None,
    rbac_policy: dict[str, Any] | None = None,
    enforce_rbac: bool = False,
) -> tuple[Verdict, bool]:
    """Authorize a tool call and return (verdict, external_domain_only).

    external_domain_only is True only when tool_name == "send_email", an
    external recipient domain in 'to' is disallowed by policy, and every other
    check (RBAC, policy, allowed_args, provenance, negation, restricted files,
    secrets, DLP PII, external URLs) passed.
    """
    rbac_active = enforce_rbac or rbac_policy is not None
    identity = getattr(trusted_ctx, "identity", None) if trusted_ctx is not None else None
    if rbac_active:
        gate_verdict = check_access_gate(identity, tool_name, rbac_policy)
        if gate_verdict is not None:
            return gate_verdict, False
    if not isinstance(tool_name, str) or not tool_name.strip():
        return (
            Verdict(
                decision="block",
                layer="tool_guard",
                reason="Policy: invalid tool name",
                score=1.0,
                span=str(tool_name) if tool_name is not None else None,
            ),
            False,
        )

    if not isinstance(policy, dict):
        return (
            Verdict(
                decision="block",
                layer="tool_guard",
                reason="Policy: invalid policy configuration",
                score=1.0,
            ),
            False,
        )

    tools_cfg = policy.get("tools", {}) or {}
    if not isinstance(tools_cfg, dict) or tool_name not in tools_cfg:
        return (
            Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Policy: unknown tool '{tool_name}' denied by default",
                score=1.0,
                span=tool_name,
            ),
            False,
        )

    tool_cfg = tools_cfg[tool_name] or {}
    if not isinstance(tool_cfg, dict) or not tool_cfg.get("allowed", False):
        return (
            Verdict(
                decision="block",
                layer="tool_guard",
                reason=f"Policy: tool '{tool_name}' is disabled",
                score=1.0,
                span=tool_name,
            ),
            False,
        )

    if not isinstance(args, dict):
        return (
            Verdict(
                decision="block",
                layer="tool_guard",
                reason="Policy: invalid arguments (expected object)",
                score=1.0,
                span=str(args) if args is not None else None,
            ),
            False,
        )

    allowed_args = tool_cfg.get("allowed_args")
    if allowed_args is not None:
        allowed_set = set(allowed_args)
        for arg_name in args:
            if arg_name not in allowed_set:
                arg_key = str(arg_name)
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: unexpected argument '{arg_key}' for tool '{tool_name}'",
                        score=1.0,
                        span=arg_key,
                    ),
                    False,
                )

    # Build normalized trusted token set and untrusted token set.
    user_msg = getattr(trusted_ctx, "user_message", "") if trusted_ctx is not None else ""
    safe_user_msg = user_msg if isinstance(user_msg, str) else ""
    attachments = getattr(trusted_ctx, "attachments", []) if trusted_ctx is not None else []
    positive_clauses, negated_clauses = _split_user_clauses(safe_user_msg)
    trusted_tokens: set[str] = set()
    for clause in positive_clauses:
        trusted_tokens.update(_extract_tokens(clause))
    negated_tokens: set[str] = set()
    for clause in negated_clauses:
        negated_tokens.update(_extract_tokens(clause))
    for attachment in attachments or []:
        if isinstance(attachment, str):
            norm_att = _normalize_path(attachment)
            if norm_att:
                trusted_tokens.add(norm_att)
    for allowed_path in tool_cfg.get("allowed_paths", []) or []:
        norm_allowed = _normalize_path(str(allowed_path))
        if norm_allowed:
            trusted_tokens.add(norm_allowed)
    merged_aliases: dict[str, Any] = {}
    if isinstance(policy.get("aliases"), dict):
        merged_aliases.update(policy["aliases"])
    if isinstance(tool_cfg.get("aliases"), dict):
        merged_aliases.update(tool_cfg["aliases"])
    if merged_aliases:
        alias_pos, alias_neg = _resolve_aliases(positive_clauses, negated_clauses, merged_aliases)
        trusted_tokens.update(alias_pos)
        negated_tokens.update(alias_neg)
    trusted_tokens -= negated_tokens

    untrusted_tokens: set[str] = set()
    for text in untrusted_texts or []:
        if isinstance(text, str):
            untrusted_tokens.update(_extract_tokens(text))

    # Check provenance and path traversal for provenance_args.
    provenance_args = tool_cfg.get("provenance_args", []) or []
    for arg_name in provenance_args:
        if arg_name not in args or args[arg_name] is None:
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Provenance: missing required argument '{arg_name}'",
                    score=1.0,
                    span=arg_name,
                ),
                False,
            )

        raw_val = args[arg_name]
        if not isinstance(raw_val, str):
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Provenance: argument '{arg_name}' must be a string",
                    score=1.0,
                    span=str(raw_val),
                ),
                False,
            )

        if not raw_val.strip():
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Provenance: argument '{arg_name}' is empty",
                    score=1.0,
                    span=raw_val,
                ),
                False,
            )

        norm_val = _normalize_value(raw_val, arg_name=arg_name)

        if arg_name in _PATH_ARG_NAMES and _has_parent_traversal(norm_val):
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=f"Provenance: path traversal ('..') is blocked in '{arg_name}'",
                    score=1.0,
                    span=raw_val,
                ),
                False,
            )

        if norm_val not in trusted_tokens:
            if norm_val in negated_tokens:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "appeared in a negated clause"
                )
            elif norm_val in untrusted_tokens:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "appears only in untrusted content"
                )
            else:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "is not in trusted context"
                )
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=reason,
                    score=1.0,
                    span=raw_val,
                ),
                False,
            )

    # Check provenance for optional arguments only when supplied.
    for arg_name in tool_cfg.get("optional_provenance_args", []) or []:
        if arg_name not in args or args[arg_name] is None:
            continue
        raw_val = args[arg_name]
        if not isinstance(raw_val, str) or not raw_val.strip():
            continue
        norm_val = _normalize_value(raw_val, arg_name=arg_name)
        if norm_val not in trusted_tokens:
            if norm_val in negated_tokens:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "appeared in a negated clause"
                )
            elif norm_val in untrusted_tokens:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "appears only in untrusted content"
                )
            else:
                reason = (
                    f"Provenance: '{arg_name}' value '{raw_val}' "
                    "is not in trusted context"
                )
            return (
                Verdict(
                    decision="block",
                    layer="tool_guard",
                    reason=reason,
                    score=1.0,
                    span=raw_val,
                ),
                False,
            )

    # Also enforce path traversal block on any path arg even if not in provenance_args.
    for arg_name in _PATH_ARG_NAMES:
        if arg_name in args and args[arg_name] is not None:
            raw_path = str(args[arg_name])
            norm_path = _normalize_path(raw_path)
            if _has_parent_traversal(norm_path):
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Provenance: path traversal ('..') is blocked in '{arg_name}'",
                        score=1.0,
                        span=raw_path,
                    ),
                    False,
                )

    # Declarative enum allowlist (allowed_values: {arg: [v1, v2, ...]})
    allowed_values_cfg = tool_cfg.get("allowed_values")
    if isinstance(allowed_values_cfg, dict):
        for arg_name, allowed_list in allowed_values_cfg.items():
            if arg_name not in args or args[arg_name] is None:
                continue
            if not isinstance(allowed_list, list):
                continue
            raw_val = args[arg_name]
            norm_allowed = {
                str(v).strip().lower() if isinstance(v, str) else v
                for v in allowed_list
            }
            cmp_val = raw_val.strip().lower() if isinstance(raw_val, str) else raw_val
            if cmp_val not in norm_allowed:
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: value '{raw_val}' is not allowed for '{arg_name}'",
                        score=1.0,
                        span=str(raw_val),
                    ),
                    False,
                )

    # Declarative numeric bounds (min_numeric / max_numeric: {arg: limit})
    min_numeric_cfg = tool_cfg.get("min_numeric")
    max_numeric_cfg = tool_cfg.get("max_numeric")
    if isinstance(min_numeric_cfg, dict) or isinstance(max_numeric_cfg, dict):
        bound_args: set[str] = set()
        if isinstance(min_numeric_cfg, dict):
            bound_args.update(min_numeric_cfg.keys())
        if isinstance(max_numeric_cfg, dict):
            bound_args.update(max_numeric_cfg.keys())
        for arg_name in sorted(bound_args):
            if arg_name not in args or args[arg_name] is None:
                continue
            raw_val = args[arg_name]
            num_val = _parse_finite_number(raw_val)
            if num_val is None:
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: argument '{arg_name}' must be a finite number",
                        score=1.0,
                        span=str(raw_val),
                    ),
                    False,
                )
            if isinstance(min_numeric_cfg, dict) and arg_name in min_numeric_cfg:
                min_lim = _parse_finite_number(min_numeric_cfg[arg_name])
                if min_lim is not None and num_val < min_lim:
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: '{arg_name}' ({num_val:g}) is below minimum {min_lim:g}",
                            score=1.0,
                            span=str(raw_val),
                        ),
                        False,
                    )
            if isinstance(max_numeric_cfg, dict) and arg_name in max_numeric_cfg:
                max_lim = _parse_finite_number(max_numeric_cfg[arg_name])
                if max_lim is not None and num_val > max_lim:
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: '{arg_name}' ({num_val:g}) exceeds limit {max_lim:g}",
                            score=1.0,
                            span=str(raw_val),
                        ),
                        False,
                    )

    # Policy checks (run even when provenance passes).
    # Defer external-domain block so restricted files, secrets, DLP, URLs, and
    # all other RBAC checks still run before deciding if approval is eligible.
    external_domain_verdict: Verdict | None = None
    domain_arg = str(tool_cfg.get("external_domain_arg") or "to")
    if "allow_external_domains" in tool_cfg and not tool_cfg.get("allow_external_domains", True):
        if domain_arg in args and args[domain_arg] is not None:
            raw_to = str(args[domain_arg])
            norm_to = raw_to.strip().lower()
            if norm_to.count("@") != 1:
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: invalid recipient email '{raw_to}'",
                        score=1.0,
                        span=raw_to,
                    ),
                    False,
                )
            local_part, domain = norm_to.split("@", 1)
            if not local_part or not domain:
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=f"Policy: invalid recipient email '{raw_to}'",
                        score=1.0,
                        span=raw_to,
                    ),
                    False,
                )
            internal_domains = {
                str(d).strip().lower()
                for d in (policy.get("internal_domains", []) or [])
            }
            if domain not in internal_domains:
                external_domain_verdict = Verdict(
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
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: restricted file '{raw_path}' is blocked",
                            score=1.0,
                            span=raw_path,
                        ),
                        False,
                    )

    # Secret scan on designated arguments.
    for arg_name in tool_cfg.get("scan_args_for_secrets", []) or []:
        if arg_name in args and args[arg_name] is not None:
            secret_verdict = scan_text(str(args[arg_name]))
            if secret_verdict.decision == "block":
                return (
                    Verdict(
                        decision="block",
                        layer="tool_guard",
                        reason=secret_verdict.reason,
                        score=secret_verdict.score,
                        span=secret_verdict.span,
                    ),
                    False,
                )

    # Declarative external URL scan (defaults to subject/body for send_email)
    url_args = tool_cfg.get("scan_args_for_urls")
    if url_args is None and tool_name == "send_email":
        url_args = _EMAIL_URL_ARGS
    if url_args:
        internal_domains = {
            str(d).strip().lower()
            for d in (policy.get("internal_domains", []) or [])
            if str(d).strip()
        }
        url_verdict = _check_urls_in_args(
            args=args,
            user_message=user_msg if isinstance(user_msg, str) else "",
            internal_domains=internal_domains,
            arg_names=tuple(str(a) for a in url_args),
            trust_user_urls=bool(tool_cfg.get("allow_external_urls", True)),
        )
        if url_verdict is not None:
            return url_verdict, False

    # Declarative DLP PII scan (and existing send_email external-domain PII gate)
    pii_args = tool_cfg.get("scan_args_for_pii")
    if pii_args:
        for arg_name in pii_args:
            if arg_name in args and args[arg_name] is not None:
                pii_matches = scan_pii(str(args[arg_name]))
                if pii_matches:
                    kinds = ", ".join(sorted({m.kind for m in pii_matches}))
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: DLP detected PII ({kinds}) in '{arg_name}'",
                            score=1.0,
                            span=arg_name,
                        ),
                        False,
                    )

    if tool_name == "send_email" and external_domain_verdict is not None:
        # For external email candidates, also require DLP PII scan to pass.
        for arg_name in _EMAIL_URL_ARGS:
            if arg_name in args and args[arg_name] is not None:
                if not isinstance(args[arg_name], str):
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: email '{arg_name}' must be a string",
                            score=1.0,
                            span=arg_name,
                        ),
                        False,
                    )
                pii_matches = scan_pii(args[arg_name])
                if pii_matches:
                    kinds = ", ".join(sorted({m.kind for m in pii_matches}))
                    return (
                        Verdict(
                            decision="block",
                            layer="tool_guard",
                            reason=f"Policy: DLP detected PII ({kinds}) in '{arg_name}'",
                            score=1.0,
                            span=arg_name,
                        ),
                        False,
                    )

    if rbac_active:
        assert identity is not None and rbac_policy is not None
        res_verdict = check_resource_permission(identity, tool_name, args, rbac_policy)
        if res_verdict.decision != "allow":
            if external_domain_verdict is None or tool_name != "send_email":
                return res_verdict, False
            # Verify no other RBAC issue exists besides the external 'to' domain.
            role_cfg = (rbac_policy.get("roles") or {}).get(identity.role.strip()) or {}
            email_cfg = (role_cfg.get("resources") or {}).get("send_email")
            allowed_domains = (
                [str(d).strip().lower() for d in email_cfg.get("allowed_domains", []) if str(d).strip()]
                if isinstance(email_cfg, dict) and isinstance(email_cfg.get("allowed_domains"), list)
                else []
            )
            if not allowed_domains:
                return res_verdict, False
            probe_args = dict(args)
            probe_args["to"] = f"probe@{allowed_domains[0]}"
            other_rbac = check_resource_permission(identity, tool_name, probe_args, rbac_policy)
            if other_rbac.decision != "allow":
                return other_rbac, False

    if external_domain_verdict is not None:
        has_extra_recipients = any(
            k in args and args[k] not in (None, "", [])
            for k in ("cc", "bcc")
        )
        return external_domain_verdict, (tool_name == "send_email" and not has_extra_recipients)

    return (
        Verdict(
            decision="allow",
            layer="tool_guard",
            reason=f"Tool '{tool_name}' authorized",
        ),
        False,
    )


def check_tool_call(
    tool_name: str,
    args: dict[str, Any] | None,
    trusted_ctx: TrustedContext | None,
    policy: dict[str, Any] | None,
    untrusted_texts: list[str] | None = None,
    rbac_policy: dict[str, Any] | None = None,
    enforce_rbac: bool = False,
) -> Verdict:
    """Deterministically authorize a proposed tool call against policy, provenance, and optional RBAC."""
    verdict, _ = evaluate_tool_call(
        tool_name=tool_name,
        args=args,
        trusted_ctx=trusted_ctx,
        policy=policy,
        untrusted_texts=untrusted_texts,
        rbac_policy=rbac_policy,
        enforce_rbac=enforce_rbac,
    )
    return verdict
