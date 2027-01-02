"""Multi-tenant Security Inspector API (/api/tenants/*).

Global Inspector (/viewer) acts as Control Plane:
- Onboard companies with UI-managed YAML policies stored directly in SQLite
- Edit any company's YAML policy directly from the UI (no codebase edits)
- Assign Security Inspector logins to auto-connected companies

Each Company Inspector (/inspector/{tenant_id}) is strictly isolated:
- KPIs, Decision Breakdown, all 8 guard layers
- Per-company Protection Override Key & API key rotation
- Full User Audit (add/remove, protection toggle, deny/restore access, report, warnings)
- Per-company Human-in-the-Loop Approval Queue
- Scoped raw verdict logs
Cross-tenant requests return 403.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from gateway.assistant import _extract_token
from gateway.auth import verify_admin_key
from gateway.auth_db import AuthDB
from gateway.external_guard import _resolve_policy_path, _validate_app_id
from gateway.tenant_db import TenantDB

router = APIRouter(prefix="/api/tenants", tags=["Multi-Tenant Inspectors"])

_TENANT_COOKIE = "warden_tenant_session"
_POLICY_DIR = (Path(__file__).resolve().parent.parent / "policy").resolve()
_PROTECTED_POLICY_FILES = frozenset({"policy.yaml", "rbac.yaml", "labels.yaml", "refund_policy.yaml"})

_BLANK_TEMPLATE = """version: 1
default: deny
internal_domains:
  - yourcompany.com

tools:
  example_read_tool:
    allowed: true
    allowed_args: [item_id]
    provenance_args: [item_id]

  example_write_tool:
    allowed: true
    allowed_args: [target, note]
    allow_external_urls: false
    scan_args_for_urls: [note]
    scan_args_for_secrets: [note]
    scan_args_for_pii: [note]
"""


def _is_global_inspector(
    authorization: str | None,
    x_warden_key: str | None,
) -> dict[str, Any] | None:
    if verify_admin_key(x_warden_key):
        return {"email": "admin@wardenai.local", "name": "Global Admin", "role": "inspector"}
    token = _extract_token(authorization)
    if not token:
        return None
    user = AuthDB().get_user_by_token(token)
    if user and user.get("role") == "inspector":
        return user
    return None


def _extract_tenant_token(request: Request, authorization: str | None) -> str | None:
    tok = _extract_token(authorization)
    if tok and tok.startswith("wt_"):
        return tok
    cookie_tok = request.cookies.get(_TENANT_COOKIE)
    if cookie_tok and cookie_tok.startswith("wt_"):
        return cookie_tok
    return None


def _require_tenant_inspector(
    tenant_id: str,
    request: Request,
    authorization: str | None,
    *,
    allow_global: bool = False,
    x_warden_key: str | None = None,
) -> dict[str, Any]:
    clean_tid = _validate_app_id(tenant_id)
    if allow_global:
        global_insp = _is_global_inspector(authorization, x_warden_key)
        if global_insp is not None:
            return global_insp

    tok = _extract_tenant_token(request, authorization)
    if not tok:
        raise HTTPException(
            status_code=401,
            detail="Tenant Security Inspector sign-in required.",
        )
    inspector = TenantDB().get_inspector_by_token(tok)
    if inspector is None:
        raise HTTPException(status_code=401, detail="Invalid or expired inspector session.")
    if inspector.get("tenant_id") != clean_tid:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: inspector belongs to a different company.",
        )
    return inspector


class CreateTenantRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    policy_name: str = Field(default="custom_policy.yaml", max_length=68)
    policy_yaml: str | None = Field(default=None, max_length=40000)
    inspector_email: str = Field(min_length=3, max_length=160)
    inspector_name: str = Field(min_length=1, max_length=120)
    inspector_password: str = Field(min_length=8, max_length=200)
    generate_api_key: bool = True


class UpdatePolicyRequest(BaseModel):
    policy_name: str | None = Field(default=None, max_length=68)
    policy_yaml: str = Field(min_length=1, max_length=40000)


class AssignInspectorRequest(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=200)


class TenantLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    password: str = Field(min_length=1, max_length=200)
    use_cookie: bool = True


class OverrideKeyRequest(BaseModel):
    override_key: str = Field(min_length=4, max_length=128)


class CreateTenantUserRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=120)
    email: str | None = Field(default=None, max_length=160)
    dept: str = Field(default="General", max_length=80)
    allow_protection_toggle: bool = True


class UserAccessPatch(BaseModel):
    chat_denied: bool


class UserPolicyPatch(BaseModel):
    chat_denied: bool | None = None
    allow_protection_toggle: bool | None = None


class TenantServicePatch(BaseModel):
    paused: bool


class TenantWarningRequest(BaseModel):
    to_email: str = Field(min_length=3, max_length=160)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=4000)


class TenantApprovalCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    description: str = Field(min_length=1, max_length=2000)
    requested_by: str = Field(min_length=1, max_length=150)
    request_type: str = Field(default="general", max_length=64)
    risk_level: str = Field(default="medium", max_length=16)
    target_resource: str | None = Field(default=None, max_length=500)
    action_payload: str | None = Field(default=None, max_length=2000)
    guard_layer: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=1000)


class TenantApprovalReviewRequest(BaseModel):
    decision: str
    comment: str = Field(default="", max_length=1000)


# --- Global Control Plane endpoints ---


@router.get("")
def list_all_tenants(
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    tenants = TenantDB().list_tenants()
    return {"tenants": tenants, "count": len(tenants)}


@router.get("/templates")
def list_policy_templates(
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    templates: list[dict[str, str]] = [
        {"id": "custom_policy.yaml", "label": "Starter Template (Custom Chatbot)", "yaml": _BLANK_TEMPLATE}
    ]
    for fname, label in (
        ("refund_policy.yaml", "Refund & Ticketing Bot (Amount Cap)"),
        ("policy.yaml", "Email & File Assistant (Generic)"),
    ):
        p = _POLICY_DIR / fname
        if p.is_file():
            templates.append({"id": fname, "label": label, "yaml": p.read_text(encoding="utf-8")})
    return {"templates": templates}


@router.get("/policies")
def list_available_policies(
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    names = sorted(
        p.name for p in _POLICY_DIR.iterdir()
        if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )
    return {"policies": names}


@router.post("")
def onboard_tenant(
    request: CreateTenantRequest,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    clean_tid = _validate_app_id(request.tenant_id)
    has_yaml = bool(request.policy_yaml and request.policy_yaml.strip())
    if not has_yaml:
        _resolve_policy_path(request.policy_name)
    try:
        created = TenantDB().create_tenant_with_inspector(
            tenant_id=clean_tid,
            name=request.name,
            policy_name=request.policy_name.strip() or "custom_policy.yaml",
            policy_yaml=request.policy_yaml if has_yaml else None,
            inspector_email=request.inspector_email,
            inspector_name=request.inspector_name,
            inspector_password=request.inspector_password,
            generate_api_key=request.generate_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, **created}


@router.patch("/{tenant_id}/service")
def toggle_tenant_service(
    tenant_id: str,
    body: TenantServicePatch,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    """Pause or resume WardenAI security protection for a single company without deleting it."""
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    clean_tid = _validate_app_id(tenant_id)
    updated = TenantDB().set_service_paused(clean_tid, bool(body.paused))
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")
    return {"ok": True, "paused": bool(body.paused), "tenant": updated}


@router.delete("/{tenant_id}")
def delete_tenant_completely(
    tenant_id: str,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    """Delete a company, all its SQLite data/verdicts, and any unshared custom policy file."""
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    clean_tid = _validate_app_id(tenant_id)
    summary = TenantDB().purge_tenant(clean_tid)
    if summary is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")

    from gateway.external_guard import clear_tenant_provenance

    clear_tenant_provenance(clean_tid)

    policy_file_deleted: str | None = None
    pname = summary["policy_name"]
    if (
        pname
        and pname not in _PROTECTED_POLICY_FILES
        and not summary["policy_still_used"]
    ):
        try:
            candidate = _resolve_policy_path(pname)
            candidate.unlink(missing_ok=True)
            policy_file_deleted = pname
        except HTTPException:
            # UI-only policy stored in SQLite (no disk file) or invalid filename — safe to ignore
            pass

    return {
        "ok": True,
        "tenant_id": clean_tid,
        "verdicts_deleted": summary["verdicts_deleted"],
        "policy_file_deleted": policy_file_deleted,
    }


@router.post("/{tenant_id}/inspectors")
def assign_tenant_inspector(
    tenant_id: str,
    body: AssignInspectorRequest,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    """Allow Global Admin to assign an Inspector login to an auto-connected company."""
    if _is_global_inspector(authorization, x_warden_key) is None:
        raise HTTPException(status_code=401, detail="Global Security Inspector authentication required.")
    clean_tid = _validate_app_id(tenant_id)
    try:
        inspector = TenantDB().add_inspector(
            tenant_id=clean_tid,
            email=body.email,
            name=body.name,
            password=body.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "inspector": inspector}


@router.put("/{tenant_id}/policy")
def save_tenant_policy(
    tenant_id: str,
    body: UpdatePolicyRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    """Save/update a company's YAML policy directly in SQLite (no codebase edits)."""
    _require_tenant_inspector(
        tenant_id,
        request,
        authorization,
        allow_global=True,
        x_warden_key=x_warden_key,
    )
    clean_tid = _validate_app_id(tenant_id)
    try:
        updated = TenantDB().update_tenant_policy(
            clean_tid,
            policy_yaml=body.policy_yaml,
            policy_name=body.policy_name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")
    return {"ok": True, "tenant": updated}


# --- Per-company Inspector auth ---


@router.get("/{tenant_id}/info")
def get_tenant_public_info(tenant_id: str) -> dict[str, Any]:
    clean_tid = _validate_app_id(tenant_id)
    tenant = TenantDB().get_tenant(clean_tid)
    if tenant is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")
    return {
        "tenant_id": tenant["tenant_id"],
        "name": tenant["name"],
        "status": tenant["status"],
        "policy_name": tenant["policy_name"],
        "policy_source": tenant["policy_source"],
        "has_api_key": tenant["has_api_key"],
        "inspector_count": tenant["inspector_count"],
    }


@router.post("/{tenant_id}/login")
def tenant_login(tenant_id: str, body: TenantLoginRequest) -> Any:
    clean_tid = _validate_app_id(tenant_id)
    db = TenantDB()
    tenant = db.get_tenant(clean_tid)
    if tenant is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")
    inspector = db.authenticate_inspector(clean_tid, body.email, body.password)
    if inspector is None:
        raise HTTPException(status_code=401, detail="Invalid email or password for this company inspector.")
    token = db.create_inspector_session(clean_tid, inspector["id"])
    resp = JSONResponse(
        content={"ok": True, "token": token, "inspector": inspector, "tenant": tenant}
    )
    if body.use_cookie:
        resp.set_cookie(key=_TENANT_COOKIE, value=token, httponly=True, samesite="lax", path="/")
    return resp


@router.post("/{tenant_id}/logout")
def tenant_logout(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> Any:
    tok = _extract_tenant_token(request, authorization)
    if tok:
        TenantDB().revoke_inspector_session(tok)
    resp = JSONResponse(content={"ok": True})
    resp.delete_cookie(key=_TENANT_COOKIE, path="/")
    return resp


@router.get("/{tenant_id}/me")
def tenant_me(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    tenant = TenantDB().get_tenant(inspector["tenant_id"])
    return {"inspector": inspector, "tenant": tenant}


@router.post("/{tenant_id}/rotate-key")
def rotate_tenant_key(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    _require_tenant_inspector(
        tenant_id, request, authorization, allow_global=True, x_warden_key=x_warden_key
    )
    clean_tid = _validate_app_id(tenant_id)
    new_key = TenantDB().rotate_api_key(clean_tid)
    if new_key is None:
        raise HTTPException(status_code=404, detail=f"Company '{clean_tid}' not found.")
    return {"ok": True, "tenant_id": clean_tid, "api_key": new_key}


@router.post("/{tenant_id}/override-key")
def set_tenant_override_key(
    tenant_id: str,
    body: OverrideKeyRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    try:
        ok = TenantDB().set_override_key(inspector["tenant_id"], body.override_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Company not found.")
    return {"ok": True, "has_override_key": True}


@router.post("/{tenant_id}/override-key/verify")
def verify_tenant_override_key(
    tenant_id: str,
    body: OverrideKeyRequest,
) -> dict[str, Any]:
    clean_tid = _validate_app_id(tenant_id)
    if not TenantDB().verify_override_key(clean_tid, body.override_key):
        raise HTTPException(status_code=401, detail="Invalid override key for this company.")
    return {"ok": True}


# --- Strictly tenant-scoped Inspector dashboard endpoints ---


@router.get("/{tenant_id}/dashboard")
def tenant_dashboard(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    clean_tid = inspector["tenant_id"]
    db = TenantDB()
    return {
        "tenant": db.get_tenant(clean_tid),
        "summary": db.get_tenant_summary(clean_tid),
        "user_count": len(db.list_tenant_users_with_stats(clean_tid)),
    }


@router.get("/{tenant_id}/logs")
def tenant_logs(
    tenant_id: str,
    request: Request,
    decision: str | None = Query(default=None),
    layer: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    clean_tid = inspector["tenant_id"]
    db = TenantDB()
    logs = db.query_tenant_logs(clean_tid, decision=decision, layer=layer, limit=limit)
    summary = db.get_tenant_summary(clean_tid)
    return {"logs": logs, "counts": summary["counts"], "total": summary["total"]}


@router.get("/{tenant_id}/users")
def tenant_users(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    users = TenantDB().list_tenant_users_with_stats(inspector["tenant_id"])
    return {"users": users, "count": len(users)}


@router.post("/{tenant_id}/users")
def add_tenant_user(
    tenant_id: str,
    body: CreateTenantUserRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    try:
        user = TenantDB().create_tenant_user(
            inspector["tenant_id"],
            user_id=body.user_id,
            display_name=body.display_name,
            email=body.email,
            dept=body.dept,
            allow_protection_toggle=body.allow_protection_toggle,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "user": user}


@router.delete("/{tenant_id}/users/{user_id}")
def remove_tenant_user(
    tenant_id: str,
    user_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    ok = TenantDB().delete_tenant_user(inspector["tenant_id"], user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="User not found in this company.")
    return {"ok": True}


@router.patch("/{tenant_id}/users/{user_id}/access")
def patch_tenant_user_access(
    tenant_id: str,
    user_id: str,
    body: UserAccessPatch,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    updated = TenantDB().set_user_denied(inspector["tenant_id"], user_id, body.chat_denied)
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found in this company.")
    return {"ok": True, "user": updated}


@router.patch("/{tenant_id}/users/{user_id}/policy")
def patch_tenant_user_policy(
    tenant_id: str,
    user_id: str,
    body: UserPolicyPatch,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    updated = TenantDB().set_user_policy(
        inspector["tenant_id"],
        user_id,
        chat_denied=body.chat_denied,
        allow_protection_toggle=body.allow_protection_toggle,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found in this company.")
    return {"ok": True, "user": updated}


@router.get("/{tenant_id}/users/{user_id}/report")
def get_tenant_user_report(
    tenant_id: str,
    user_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    rep = TenantDB().get_user_report(inspector["tenant_id"], user_id)
    if rep is None:
        raise HTTPException(status_code=404, detail="User not found in this company.")
    return rep


@router.post("/{tenant_id}/users/{user_id}/warn")
def warn_tenant_user(
    tenant_id: str,
    user_id: str,
    body: TenantWarningRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    rec = TenantDB().record_warning(
        tenant_id=inspector["tenant_id"],
        user_id=user_id,
        to_email=body.to_email,
        subject=body.subject,
        body=body.body,
        sent_by=inspector["email"],
    )
    return {"ok": True, "warning": rec}


@router.get("/{tenant_id}/warnings")
def list_tenant_warnings(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    warnings = TenantDB().list_warnings(inspector["tenant_id"])
    return {"warnings": warnings, "count": len(warnings)}


@router.get("/{tenant_id}/policy")
def get_tenant_policy(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(default=None),
    x_warden_key: str | None = Header(default=None, alias="X-Warden-Key"),
) -> dict[str, Any]:
    _require_tenant_inspector(
        tenant_id, request, authorization, allow_global=True, x_warden_key=x_warden_key
    )
    clean_tid = _validate_app_id(tenant_id)
    db = TenantDB()
    tenant = db.get_tenant(clean_tid)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Company not found.")
    stored_name, stored_yaml = db.get_effective_policy(clean_tid)
    if stored_yaml:
        return {
            "tenant_id": clean_tid,
            "policy_name": stored_name or tenant["policy_name"],
            "source": "ui",
            "yaml": stored_yaml,
        }
    policy_path = _resolve_policy_path(tenant["policy_name"])
    return {
        "tenant_id": clean_tid,
        "policy_name": tenant["policy_name"],
        "source": "file",
        "yaml": policy_path.read_text(encoding="utf-8"),
    }


@router.get("/{tenant_id}/approvals")
def list_tenant_approvals(
    tenant_id: str,
    request: Request,
    status: str | None = Query(default=None),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    reqs = TenantDB().list_approvals(inspector["tenant_id"], status=status)
    return {"requests": reqs, "count": len(reqs)}


@router.post("/{tenant_id}/approvals")
def submit_tenant_approval(
    tenant_id: str,
    body: TenantApprovalCreateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    try:
        created = TenantDB().create_approval(
            inspector["tenant_id"],
            title=body.title,
            description=body.description,
            requested_by=body.requested_by,
            request_type=body.request_type,
            risk_level=body.risk_level,
            target_resource=body.target_resource,
            action_payload=body.action_payload,
            guard_layer=body.guard_layer,
            reason=body.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return created


@router.post("/{tenant_id}/approvals/{approval_id}/review")
def review_tenant_approval(
    tenant_id: str,
    approval_id: int,
    body: TenantApprovalReviewRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    inspector = _require_tenant_inspector(tenant_id, request, authorization)
    try:
        updated = TenantDB().review_approval(
            inspector["tenant_id"],
            approval_id,
            decision=body.decision,
            reviewed_by=inspector["email"],
            comment=body.comment,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=409, detail="Request not found or already reviewed.")
    return updated
