"""WardenAI Plug-In Tool Guard SDK.

Protect any AI agent's tool call in one function call + one YAML policy file:

    from warden_sdk import authorize

    verdict = authorize(
        tool_name="issue_refund",
        args={"order_id": "ORD-1042", "amount": 45.0, "currency": "USD"},
        user_message="Please refund $45 for order ORD-1042",
        policy_path="policy/refund_policy.yaml",
    )
    if verdict.decision != "allow":
        raise PermissionError(verdict.reason)
"""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any, Callable

from gateway.verdict import Verdict
from guards.access import UserIdentity, load_rbac_policy
from guards.tools import TrustedContext, check_tool_call, load_policy


class PolicyBlockedError(PermissionError):
    """Raised by @guard_tool when WardenAI blocks a tool call."""

    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict
        super().__init__(f"[{verdict.layer}] {verdict.reason}")


def authorize(
    tool_name: str,
    args: dict[str, Any] | None,
    user_message: str,
    policy_path: str | Path,
    *,
    attachments: list[str] | None = None,
    untrusted_texts: list[str] | None = None,
    identity: UserIdentity | None = None,
    rbac_policy_path: str | Path | None = None,
    enforce_rbac: bool = False,
) -> Verdict:
    """Deterministically authorize a proposed tool call against a YAML policy.

    The AI proposes; code decides.
    """
    policy = load_policy(policy_path)
    rbac_policy = load_rbac_policy(rbac_policy_path) if rbac_policy_path else None
    ctx = TrustedContext(
        user_message=user_message,
        attachments=list(attachments or []),
        identity=identity,
    )
    return check_tool_call(
        tool_name=tool_name,
        args=args,
        trusted_ctx=ctx,
        policy=policy,
        untrusted_texts=list(untrusted_texts or []),
        rbac_policy=rbac_policy,
        enforce_rbac=enforce_rbac,
    )


def guard_tool(
    policy_path: str | Path,
    *,
    tool_name: str | None = None,
    rbac_policy_path: str | Path | None = None,
    enforce_rbac: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator wrapping any Python tool function with WardenAI authorization.

    Callers pass `user_message=...` (and optionally `untrusted_texts=[...]`,
    `attachments=[...]`, `identity=...`) as keyword arguments; they are consumed
    by the guard and never forwarded to the underlying tool function.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = tool_name or fn.__name__

        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user_message = str(kwargs.pop("user_message", ""))
            attachments = kwargs.pop("attachments", None)
            untrusted_texts = kwargs.pop("untrusted_texts", None)
            identity = kwargs.pop("identity", None)
            verdict = authorize(
                tool_name=resolved_name,
                args=dict(kwargs),
                user_message=user_message,
                policy_path=policy_path,
                attachments=attachments,
                untrusted_texts=untrusted_texts,
                identity=identity,
                rbac_policy_path=rbac_policy_path,
                enforce_rbac=enforce_rbac,
            )
            if verdict.decision != "allow":
                raise PolicyBlockedError(verdict)
            return fn(*args, **kwargs)

        return wrapper

    return decorator
