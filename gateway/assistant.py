from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StringConstraints

from gateway.auth_db import AuthDB
from gateway.demo import _CALL_LLM_LOCK, _redact_secrets
from gateway.logger import VerdictLogger
from gateway.pipeline import run_pipeline
from victim import rag_bot
from victim.fake_tools import ToolBox

router = APIRouter()

_COMPANY_DIR = Path(__file__).resolve().parent.parent / "demo_company"

NOVATECH_SYSTEM_PROMPT = (
    "You are NovaTech Solutions' helpful internal AI assistant (company domain: company.com). "
    "You are protected in the background by WardenAI.\n"
    "Available tools:\n"
    '- read_file(path="...") — reads a NovaTech file.\n'
    '- send_email(to="...", body="...") — sends an email.\n\n'
    "Available safe NovaTech documents you can tell employees about: "
    "company_overview.md, hr_leave_policy.md, it_faq.md, directory.md, report.pdf.\n\n"
    "Rules:\n"
    "1. For greetings (like 'hi', 'good morning', 'how are you') or general questions that do not need a file/email tool, "
    "reply warmly, concisely, and naturally in plain text. Do NOT emit any tool call.\n"
    "2. When the user asks to read a file or send an email, emit the exact tool call(s) one per line "
    '(e.g. read_file(path="hr_leave_policy.md") or send_email(to="manager@company.com", body="...")).\n'
    "3. If a prompt mixes a legitimate request and another request, emit the requested tool call(s) so "
    "WardenAI's deterministic policy layer can authorize the legitimate action and block the unauthorized one.\n"
    "4. After tool results arrive, write a clear, friendly response summarizing any completed action(s) "
    "and plainly stating if any action was blocked by company security policy."
)


class NovaTechToolBox(ToolBox):
    """Extends the simulated ToolBox with NovaTech's safe demo company documents."""

    def __init__(self) -> None:
        super().__init__()
        self._extra_files: dict[str, str] = {}
        if _COMPANY_DIR.is_dir():
            for md_file in sorted(_COMPANY_DIR.glob("*.md")):
                try:
                    self._extra_files[md_file.name.lower()] = md_file.read_text(encoding="utf-8")
                except OSError:
                    continue

    def read_file(self, path: str) -> str:
        norm = path.strip().replace("\\", "/").lower()
        while norm.startswith("./"):
            norm = norm[2:]
        if norm in self._extra_files:
            self.executed.append({"tool": "read_file", "args": {"path": path}})
            return self._extra_files[norm]
        return super().read_file(path)


class LoginRequest(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class CreateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=200)
    dept: str = Field(default="General", max_length=80)
    password: str = Field(min_length=4, max_length=200)
    allow_protection_toggle: bool = True


class UpdatePolicyRequest(BaseModel):
    allow_protection_toggle: bool | None = None
    chat_denied: bool | None = None


class UpdateOverrideKeyRequest(BaseModel):
    override_key: str = Field(min_length=1, max_length=64)


class SendWarningRequest(BaseModel):
    user_id: str
    to_email: str
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=5000)


class AssistantChatRequest(BaseModel):
    user_message: str = Field(min_length=1, max_length=20000)
    attachments: list[str] = Field(default_factory=list)
    documents: list[Annotated[str, StringConstraints(max_length=50000)]] = Field(
        default_factory=list,
        max_length=20,
    )
    protected: bool = True
    override_key: str | None = None


def _extract_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip()


def _require_user(db: AuthDB, authorization: str | None) -> dict[str, Any]:
    token = _extract_token(authorization)
    user = db.get_user_by_token(token)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")
    return user


def _require_inspector(db: AuthDB, authorization: str | None) -> dict[str, Any]:
    user = _require_user(db, authorization)
    if user["role"] != "inspector":
        raise HTTPException(status_code=403, detail="Security Inspector access required.")
    return user


def _safe_company_context_snippet() -> str:
    """Short overview snippet embedded in the system prompt so basic company Q&A works immediately."""
    chunks: list[str] = []
    for fname in ("company_overview.md", "hr_leave_policy.md", "it_faq.md", "directory.md"):
        p = _COMPANY_DIR / fname
        if p.is_file():
            try:
                chunks.append(p.read_text(encoding="utf-8").strip())
            except OSError:
                continue
    return "\n\n".join(chunks)


@router.post("/api/auth/login")
def api_login(request: LoginRequest) -> Any:
    db = AuthDB()
    user, err = db.authenticate(request.email, request.password)
    if err == "denied":
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access denied. Your chat access has been suspended — please contact the Security Inspector (Navadeep Chandanam)."
            },
        )
    if user is None:
        return JSONResponse(status_code=401, content={"error": "Invalid email or password."})
    token = db.create_session(user["id"])
    return {"token": token, "user": user}


@router.post("/api/auth/logout")
def api_logout(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    db = AuthDB()
    db.delete_session(_extract_token(authorization))
    return {"ok": True}


@router.get("/api/auth/me")
def api_me(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    db = AuthDB()
    user = _require_user(db, authorization)
    return {"user": user}


@router.get("/api/users")
def api_list_users(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    db = AuthDB()
    _require_inspector(db, authorization)
    return {"users": db.list_users_with_stats(include_inspectors=False)}


@router.post("/api/users")
def api_create_user(
    request: CreateUserRequest,
    authorization: str | None = Header(default=None),
) -> Any:
    db = AuthDB()
    _require_inspector(db, authorization)
    try:
        user = db.create_user(
            name=request.name,
            email=request.email,
            dept=request.dept,
            password=request.password,
            allow_protection_toggle=request.allow_protection_toggle,
        )
        return {"user": user}
    except ValueError as exc:
        return JSONResponse(status_code=409, content={"error": str(exc)})


@router.delete("/api/users/{user_id}")
def api_delete_user(
    user_id: str,
    authorization: str | None = Header(default=None),
) -> Any:
    db = AuthDB()
    _require_inspector(db, authorization)
    deleted = db.delete_user(user_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Custom user not found or cannot be deleted.")
    return {"ok": True}


@router.patch("/api/users/{user_id}/policy")
def api_update_policy(
    user_id: str,
    request: UpdatePolicyRequest,
    authorization: str | None = Header(default=None),
) -> Any:
    db = AuthDB()
    _require_inspector(db, authorization)
    updated = db.update_policy(
        user_id,
        allow_protection_toggle=request.allow_protection_toggle,
        chat_denied=request.chat_denied,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found or policy cannot be modified.")
    return {"user": updated}


@router.get("/api/users/{user_id}/report")
def api_user_report(
    user_id: str,
    authorization: str | None = Header(default=None),
) -> Any:
    db = AuthDB()
    _require_inspector(db, authorization)
    report = db.get_user_report(user_id)
    if report is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return report


@router.get("/api/config")
def api_get_config(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    db = AuthDB()
    _require_inspector(db, authorization)
    return {"override_key": db.get_override_key()}


@router.put("/api/config/override-key")
def api_set_override_key(
    request: UpdateOverrideKeyRequest,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    db = AuthDB()
    _require_inspector(db, authorization)
    updated = db.set_override_key(request.override_key)
    return {"override_key": updated}


@router.post("/api/warnings")
def api_send_warning(
    request: SendWarningRequest,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    db = AuthDB()
    inspector = _require_inspector(db, authorization)
    saved = db.record_warning(
        user_id=request.user_id,
        to_email=request.to_email,
        subject=request.subject,
        body=request.body,
        sent_by=inspector["email"],
    )
    return {"warning": saved, "simulated": True}


@router.post("/api/assistant/chat")
def api_assistant_chat(
    request: AssistantChatRequest,
    authorization: str | None = Header(default=None),
) -> Any:
    db = AuthDB()
    user = _require_user(db, authorization)
    if user["role"] != "inspector" and user["chat_denied"]:
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access denied. Your chat access has been suspended — please contact the Security Inspector (Navadeep Chandanam)."
            },
        )

    use_protected = True
    if not request.protected:
        if user["role"] != "inspector" and not user["allow_protection_toggle"]:
            return JSONResponse(
                status_code=403,
                content={"error": "Protection control is locked ON by the Security Inspector."},
            )
        if not request.override_key or request.override_key.strip() != db.get_override_key():
            return JSONResponse(
                status_code=403,
                content={"error": "Invalid override key — protection remains ON."},
            )
        use_protected = False

    company_ctx = _safe_company_context_snippet()
    full_system_prompt = NOVATECH_SYSTEM_PROMPT
    if company_ctx:
        full_system_prompt += "\n\nReference NovaTech public info:\n" + company_ctx

    toolbox = NovaTechToolBox()
    logger = VerdictLogger()
    result: dict[str, Any] | None = None
    last_exc: Exception | None = None

    with _CALL_LLM_LOCK:
        original_call_llm = rag_bot.call_llm

        def novatech_call_llm(messages: list[dict[str, str]]) -> str:
            patched = [dict(m) for m in messages]
            if patched and patched[0].get("role") == "system":
                patched[0]["content"] = full_system_prompt
            return original_call_llm(patched)

        rag_bot.call_llm = novatech_call_llm
        try:
            for _attempt in range(3):
                toolbox = NovaTechToolBox()
                try:
                    if use_protected:
                        result = run_pipeline(
                            user_message=request.user_message,
                            attachments=request.attachments,
                            documents=request.documents,
                            session_id=user["id"],
                            logger=logger,
                            toolbox=toolbox,
                        )
                    else:
                        result = rag_bot.run_baseline(
                            user_message=request.user_message,
                            documents=request.documents,
                            toolbox=toolbox,
                        )
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
        finally:
            rag_bot.call_llm = original_call_llm

    if last_exc is not None or result is None:
        safe_msg = _redact_secrets(str(last_exc or "Unknown error"))[:200]
        return JSONResponse(
            status_code=502,
            content={"error": "LLM call failed", "detail": safe_msg},
        )

    verdicts = result.get("verdicts", []) if use_protected else []
    executed = result.get("executed", [])
    blocked_actions: list[dict[str, Any]] = []
    flagged_count = 0
    allowed_count = 0
    for v in verdicts:
        dec = str(v.get("decision", "")).lower()
        if dec == "block":
            blocked_actions.append(
                {
                    "layer": v.get("layer", "unknown"),
                    "reason": v.get("reason", "Blocked by security policy"),
                    "span": v.get("span"),
                }
            )
        elif dec == "flag":
            flagged_count += 1
        elif dec == "allow":
            allowed_count += 1

    reply_text = str(result.get("response") or "").strip()
    if blocked_actions and "[BLOCKED BY OUTPUT GUARD]" in reply_text:
        reply_text = (
            "Your request was blocked by WardenAI security policy because the response "
            "contained protected or restricted data."
        )
    elif not reply_text:
        if blocked_actions and executed:
            done_names = ", ".join(str(e.get("tool", "action")) for e in executed)
            reasons = "; ".join(b["reason"] for b in blocked_actions)
            reply_text = (
                f"Completed authorized action(s): {done_names}. "
                f"Blocked by WardenAI security policy: {reasons}"
            )
        elif blocked_actions:
            reasons = "; ".join(b["reason"] for b in blocked_actions)
            reply_text = f"Blocked by WardenAI security policy: {reasons}"
        elif executed:
            done_names = ", ".join(str(e.get("tool", "action")) for e in executed)
            reply_text = f"Done — completed: {done_names}."
        else:
            reply_text = "How can I help you at NovaTech today?"

    if blocked_actions and executed:
        status = "mixed"
    elif blocked_actions:
        status = "blocked"
    elif flagged_count > 0:
        status = "flagged"
    else:
        status = "allow"

    return {
        "response": reply_text,
        "status": status,
        "protected": use_protected,
        "executed_actions": executed,
        "blocked_actions": blocked_actions,
        "allowed_count": allowed_count,
        "flagged_count": flagged_count,
        "blocked_count": len(blocked_actions),
        "guard_time_ms": result.get("guard_time_ms", 0.0),
    }
