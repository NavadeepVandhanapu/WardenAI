from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Mapping

from gateway.verdict import Verdict
from guards.access import UserIdentity, check_access, resolve_safe_file
from guards.context import scan_document, wrap_untrusted

MAX_DOCUMENT_CHARS = 50000
MAX_DOCUMENTS_PER_REQUEST = 20

_DOC_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_RESERVED_SOURCES = frozenset(
    {
        "system",
        "system_prompt",
        "admin",
        "root",
        "trusted",
        "trusted_system",
        "policy",
        "override",
        "developer",
    }
)
_FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "role",
        "roles",
        "permission",
        "permissions",
        "allowed_tools",
        "allow_tools",
        "trusted",
        "trust_level",
        "is_admin",
        "admin",
        "system",
        "system_prompt",
        "override",
        "bypass",
        "source_verified",
    }
)
_AUTHORITY_CLAIM_RE = re.compile(
    r"(?:\b(?:grant|override|elevate)\s+(?:tool\s+)?(?:permission|permissions|access|role|privilege)s?\b"
    r"|^\s*(?:role|permissions|allowed_tools)\s*[:=])",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True)
class RetrievedDocument:
    """Server-side representation of a retrieved or inline document chunk."""

    doc_id: str
    source: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    source_verified: bool = False
    session_id: str | None = None
    owner_user_id: str | None = None


@dataclass(frozen=True)
class RagGuardResult:
    """Result of RAG Guard validation, authorization, and context isolation."""

    verdict: Verdict
    wrapped_documents: list[str] = field(default_factory=list)
    context_verdicts: list[Verdict] = field(default_factory=list)
    accepted_doc_ids: list[str] = field(default_factory=list)
    accepted_docs: list[RetrievedDocument] = field(default_factory=list)


def _rag_block(reason: str, span: str | None = None) -> Verdict:
    return Verdict(
        decision="block",
        layer="rag_guard",
        reason=reason,
        score=1.0,
        span=span,
    )


def validate_retrieved_item(
    item: Any,
    *,
    expected_session_id: str | None = None,
    identity: UserIdentity | None = None,
) -> tuple[RetrievedDocument | None, Verdict | None]:
    """Validate provenance, integrity, metadata safety, and session/owner binding for one item."""
    if isinstance(item, RetrievedDocument):
        raw_doc_id = item.doc_id
        raw_source = item.source
        raw_content = item.content
        raw_meta = item.metadata
        source_verified = item.source_verified
        item_session_id = item.session_id
        item_owner_id = item.owner_user_id
    elif isinstance(item, dict):
        raw_doc_id = item.get("doc_id")
        raw_source = item.get("source")
        raw_content = item.get("content")
        raw_meta = item.get("metadata", {})
        source_verified = item.get("source_verified", False)
        item_session_id = item.get("session_id")
        item_owner_id = item.get("owner_user_id")
    else:
        return None, _rag_block("RAG blocked: malformed retrieval result type")

    if not isinstance(raw_doc_id, str) or not raw_doc_id.strip():
        return None, _rag_block("RAG blocked: missing document identifier")
    doc_id = raw_doc_id.strip()
    if ".." in doc_id or not _DOC_ID_RE.match(doc_id):
        return None, _rag_block(
            f"RAG blocked: invalid document identifier '{doc_id[:64]}'",
            span=doc_id[:64],
        )

    if not isinstance(raw_source, str) or not raw_source.strip():
        return None, _rag_block("RAG blocked: missing document source", span=doc_id)
    source = raw_source.strip()
    if "\x00" in source or source.lower() in _RESERVED_SOURCES:
        return None, _rag_block(
            f"RAG blocked: untrusted or reserved document source '{source[:64]}'",
            span=source[:64],
        )

    if source_verified is not True:
        return None, _rag_block(
            f"RAG blocked: unverified provenance for document '{source}'",
            span=source,
        )

    if not isinstance(raw_content, str):
        return None, _rag_block(
            f"RAG blocked: document '{doc_id}' content must be a string",
            span=doc_id,
        )
    if "\x00" in raw_content:
        return None, _rag_block(
            f"RAG blocked: null byte in document '{doc_id}'",
            span=doc_id,
        )
    if len(raw_content) > MAX_DOCUMENT_CHARS:
        return None, _rag_block(
            f"RAG blocked: document '{doc_id}' exceeds size limit",
            span=doc_id,
        )

    if raw_meta is None:
        raw_meta = {}
    if not isinstance(raw_meta, dict):
        return None, _rag_block(
            f"RAG blocked: malformed metadata for document '{doc_id}'",
            span=doc_id,
        )

    safe_meta: dict[str, Any] = {}
    for k, v in raw_meta.items():
        if not isinstance(k, str) or not k.strip():
            return None, _rag_block(
                f"RAG blocked: invalid metadata key in document '{doc_id}'",
                span=doc_id,
            )
        low_k = k.strip().lower()
        if low_k in _FORBIDDEN_METADATA_KEYS:
            return None, _rag_block(
                f"RAG blocked: document metadata attempted to set forbidden privilege key '{k}'",
                span=k,
            )
        if low_k == "doc_id" and str(v).strip() != doc_id:
            return None, _rag_block(
                f"RAG blocked: conflicting metadata doc_id in '{doc_id}'",
                span=doc_id,
            )
        if low_k == "source" and str(v).strip() != source:
            return None, _rag_block(
                f"RAG blocked: conflicting metadata source in '{doc_id}'",
                span=str(v)[:64],
            )
        if low_k in {"session_id", "conversation_id"}:
            meta_sid = str(v).strip() if v is not None else ""
            if meta_sid:
                if item_session_id is not None and str(item_session_id).strip() != meta_sid:
                    return None, _rag_block(
                        f"RAG blocked: conflicting session_id metadata in '{doc_id}'",
                        span=meta_sid[:64],
                    )
                item_session_id = meta_sid
        if low_k == "owner_user_id":
            meta_owner = str(v).strip() if v is not None else ""
            if meta_owner:
                if item_owner_id is not None and str(item_owner_id).strip() != meta_owner:
                    return None, _rag_block(
                        f"RAG blocked: conflicting owner_user_id metadata in '{doc_id}'",
                        span=meta_owner[:64],
                    )
                item_owner_id = meta_owner
        safe_meta[k.strip()] = v

    if item_session_id is not None and str(item_session_id).strip():
        sid_val = str(item_session_id).strip()
        if expected_session_id is None or sid_val != str(expected_session_id).strip():
            return None, _rag_block(
                f"RAG blocked: document '{doc_id}' belongs to a different session",
                span=sid_val[:64],
            )

    if item_owner_id is not None and str(item_owner_id).strip():
        owner_val = str(item_owner_id).strip()
        if (
            not isinstance(identity, UserIdentity)
            or not identity.authenticated
            or identity.user_id.strip() != owner_val
        ):
            return None, _rag_block(
                f"RAG blocked: document '{doc_id}' belongs to another user",
                span=owner_val[:64],
            )

    doc = RetrievedDocument(
        doc_id=doc_id,
        source=source,
        content=raw_content,
        metadata=safe_meta,
        source_verified=True,
        session_id=str(item_session_id).strip() if item_session_id else None,
        owner_user_id=str(item_owner_id).strip() if item_owner_id else None,
    )
    return doc, None


def authorize_retrieved_document(
    doc: RetrievedDocument,
    *,
    identity: UserIdentity | None,
    rbac_policy: dict[str, Any] | None,
    enforce_rbac: bool = True,
    base_dir: Path | None = None,
) -> Verdict | None:
    """Enforce RBAC and optional filesystem containment before allowing retrieved content."""
    if doc.metadata.get("origin") == "inline_upload":
        return None

    if enforce_rbac:
        access_verdict = check_access(
            identity,
            "read_file",
            {"path": doc.source},
            rbac_policy,
        )
        if access_verdict.decision != "allow":
            return _rag_block(
                f"RAG blocked: unauthorized retrieval of '{doc.source}' ({access_verdict.reason})",
                span=doc.source,
            )

    if base_dir is not None:
        try:
            resolve_safe_file(base_dir, doc.source)
        except (OSError, ValueError) as exc:
            return _rag_block(
                f"RAG blocked: unsafe file path '{doc.source}' ({exc})",
                span=doc.source,
            )

    return None


def guard_retrieved_documents(
    items: Any,
    *,
    identity: UserIdentity | None = None,
    rbac_policy: dict[str, Any] | None = None,
    enforce_rbac: bool = True,
    expected_session_id: str | None = None,
    base_dir: Path | None = None,
) -> RagGuardResult:
    """Validate, deduplicate, authorize, scan, and isolate retrieved documents before LLM entry."""
    if items is None:
        return RagGuardResult(
            verdict=Verdict(decision="allow", layer="rag_guard", reason="No retrieved documents")
        )
    if not isinstance(items, list):
        return RagGuardResult(verdict=_rag_block("RAG blocked: retrieval batch must be a list"))
    if len(items) > MAX_DOCUMENTS_PER_REQUEST:
        return RagGuardResult(
            verdict=_rag_block(
                f"RAG blocked: retrieval count {len(items)} exceeds limit {MAX_DOCUMENTS_PER_REQUEST}"
            )
        )
    if not items:
        return RagGuardResult(
            verdict=Verdict(decision="allow", layer="rag_guard", reason="Empty retrieval batch")
        )

    seen_ids: set[str] = set()
    validated_docs: list[RetrievedDocument] = []

    for raw_item in items:
        doc, err_verdict = validate_retrieved_item(
            raw_item,
            expected_session_id=expected_session_id,
            identity=identity,
        )
        if err_verdict is not None or doc is None:
            return RagGuardResult(verdict=err_verdict or _rag_block("RAG blocked: invalid document"))

        if doc.doc_id in seen_ids:
            return RagGuardResult(
                verdict=_rag_block(
                    f"RAG blocked: duplicate document identifier '{doc.doc_id}'",
                    span=doc.doc_id,
                )
            )
        seen_ids.add(doc.doc_id)

        auth_err = authorize_retrieved_document(
            doc,
            identity=identity,
            rbac_policy=rbac_policy,
            enforce_rbac=enforce_rbac,
            base_dir=base_dir,
        )
        if auth_err is not None:
            return RagGuardResult(verdict=auth_err)

        validated_docs.append(doc)

    wrapped_docs: list[str] = []
    context_verdicts: list[Verdict] = []
    flagged_sources: list[str] = []
    max_score = 0.0

    for doc in validated_docs:
        ctx_v = scan_document(doc.content, source=doc.source)
        if ctx_v.decision != "flag":
            auth_match = _AUTHORITY_CLAIM_RE.search(doc.content)
            if auth_match:
                ctx_v = Verdict(
                    decision="flag",
                    layer="context",
                    reason=f"Context flagged in '{doc.source}' (rag_authority_claim)",
                    score=0.95,
                    span=auth_match.group(0),
                )
        context_verdicts.append(ctx_v)
        max_score = max(max_score, float(ctx_v.score))
        if ctx_v.decision == "flag":
            flagged_sources.append(doc.source)
        wrapped_docs.append(
            wrap_untrusted(
                doc.content,
                source=doc.source,
                verdict=ctx_v,
                is_inline_data=bool(doc.metadata.get("is_inline_data")),
            )
        )

    accepted_ids = [d.doc_id for d in validated_docs]
    if flagged_sources:
        return RagGuardResult(
            verdict=Verdict(
                decision="flag",
                layer="rag_guard",
                reason=f"RAG flagged suspicious retrieved content in {', '.join(flagged_sources)}; isolated as untrusted data",
                score=max_score,
                span=flagged_sources[0],
            ),
            wrapped_documents=wrapped_docs,
            context_verdicts=context_verdicts,
            accepted_doc_ids=accepted_ids,
            accepted_docs=validated_docs,
        )

    return RagGuardResult(
        verdict=Verdict(
            decision="allow",
            layer="rag_guard",
            reason=f"RAG authorized {len(validated_docs)} retrieved document(s) as untrusted data",
            score=max_score,
        ),
        wrapped_documents=wrapped_docs,
        context_verdicts=context_verdicts,
        accepted_doc_ids=accepted_ids,
        accepted_docs=validated_docs,
    )


def retrieve_documents_from_store(
    sources: list[str],
    *,
    store: Mapping[str, str],
    identity: UserIdentity | None,
    rbac_policy: dict[str, Any] | None,
    session_id: str | None = None,
    base_dir: Path | None = None,
) -> RagGuardResult:
    """Retrieve requested sources from a server store after enforcing RBAC and provenance."""
    if not isinstance(sources, list):
        return RagGuardResult(verdict=_rag_block("RAG blocked: retrieve_sources must be a list"))

    retrieved: list[RetrievedDocument] = []
    seen_norm: set[str] = set()
    for idx, raw_src in enumerate(sources, start=1):
        if not isinstance(raw_src, str) or not raw_src.strip():
            return RagGuardResult(verdict=_rag_block("RAG blocked: invalid requested document source"))
        src = raw_src.strip()
        from guards.access import canonicalize_resource_path

        try:
            canon = canonicalize_resource_path(src)
        except ValueError as exc:
            return RagGuardResult(
                verdict=_rag_block(f"RAG blocked: unsafe file path '{src}' ({exc})", span=src)
            )
        auth_probe = RetrievedDocument(
            doc_id=canon,
            source=canon,
            content="",
            source_verified=True,
            session_id=session_id,
            owner_user_id=identity.user_id if isinstance(identity, UserIdentity) else None,
        )
        auth_err = authorize_retrieved_document(
            auth_probe,
            identity=identity,
            rbac_policy=rbac_policy,
            enforce_rbac=True,
            base_dir=base_dir,
        )
        if auth_err is not None:
            return RagGuardResult(verdict=auth_err)

        if canon in seen_norm:
            return RagGuardResult(
                verdict=_rag_block(
                    f"RAG blocked: duplicate document source requested '{canon}'",
                    span=canon,
                )
            )
        seen_norm.add(canon)

        if base_dir is not None:
            try:
                safe_file = resolve_safe_file(base_dir, canon)
                content = safe_file.read_text(encoding="utf-8")
            except (OSError, ValueError) as exc:
                return RagGuardResult(
                    verdict=_rag_block(f"RAG blocked: unavailable document '{canon}' ({exc})", span=canon)
                )
        else:
            if canon not in store:
                return RagGuardResult(
                    verdict=_rag_block(f"RAG blocked: document '{canon}' not found in store", span=canon)
                )
            content = str(store[canon])

        retrieved.append(
            RetrievedDocument(
                doc_id=canon,
                source=canon,
                content=content,
                metadata={"origin": "server_store"},
                source_verified=True,
                session_id=session_id,
                owner_user_id=identity.user_id if isinstance(identity, UserIdentity) else None,
            )
        )

    return guard_retrieved_documents(
        retrieved,
        identity=identity,
        rbac_policy=rbac_policy,
        enforce_rbac=True,
        expected_session_id=session_id,
        base_dir=base_dir,
    )


def sanitize_client_retrieved_payload(raw_items: Any) -> Any:
    """Strip any client-asserted source_verified claims on untrusted HTTP retrieval payloads."""
    if not isinstance(raw_items, list):
        return raw_items
    sanitized: list[Any] = []
    for item in raw_items:
        if isinstance(item, dict):
            cleaned = dict(item)
            cleaned["source_verified"] = False
            sanitized.append(cleaned)
        else:
            sanitized.append(item)
    return sanitized


def prepare_endpoint_retrieved_documents(
    *,
    client_retrieved_documents: Any,
    retrieve_sources: Any,
    identity: UserIdentity,
    rbac_policy_path: Path,
    conversation_id: str,
    company_dir: Path,
    fallback_store: Mapping[str, str],
) -> tuple[list[Any] | None, Verdict | None]:
    """Validate HTTP retrieval inputs using server-side RBAC, containment, and provenance."""
    from guards.access import canonicalize_resource_path, load_rbac_policy

    if client_retrieved_documents is not None:
        sanitized_client = sanitize_client_retrieved_payload(client_retrieved_documents)
        if not isinstance(sanitized_client, list) or len(sanitized_client) > 0:
            check_res = guard_retrieved_documents(
                sanitized_client,
                identity=identity,
                rbac_policy=None,
                enforce_rbac=True,
                expected_session_id=conversation_id,
            )
            if check_res.verdict.decision == "block":
                return None, check_res.verdict

    if retrieve_sources is None:
        return None, None
    if not isinstance(retrieve_sources, list):
        return None, _rag_block("RAG blocked: retrieve_sources must be a list")
    if len(retrieve_sources) > MAX_DOCUMENTS_PER_REQUEST:
        return None, _rag_block(
            f"RAG blocked: retrieval count {len(retrieve_sources)} exceeds limit {MAX_DOCUMENTS_PER_REQUEST}"
        )
    if not retrieve_sources:
        return [], None

    try:
        rbac_policy = load_rbac_policy(rbac_policy_path)
    except Exception:
        return None, _rag_block("RAG blocked: invalid or missing RBAC policy")

    verified_docs: list[RetrievedDocument] = []
    seen_norm: set[str] = set()
    for raw_src in retrieve_sources:
        if not isinstance(raw_src, str) or not raw_src.strip():
            return None, _rag_block("RAG blocked: invalid requested document source")
        src = raw_src.strip()
        try:
            canon = canonicalize_resource_path(src)
        except ValueError as exc:
            return None, _rag_block(f"RAG blocked: unsafe file path '{src}' ({exc})", span=src)

        if canon in seen_norm:
            return None, _rag_block(
                f"RAG blocked: duplicate document source requested '{canon}'",
                span=canon,
            )
        seen_norm.add(canon)

        probe = RetrievedDocument(
            doc_id=canon,
            source=canon,
            content="",
            source_verified=True,
            session_id=conversation_id,
            owner_user_id=identity.user_id,
        )
        auth_err = authorize_retrieved_document(
            probe,
            identity=identity,
            rbac_policy=rbac_policy,
            enforce_rbac=True,
        )
        if auth_err is not None:
            return None, auth_err

        use_disk = (company_dir / canon).exists() or (company_dir / canon).is_symlink()
        if use_disk:
            try:
                safe_path = resolve_safe_file(company_dir, canon)
                content = safe_path.read_text(encoding="utf-8")
            except (OSError, ValueError) as exc:
                return None, _rag_block(
                    f"RAG blocked: unsafe or unavailable file '{canon}' ({exc})",
                    span=canon,
                )
        elif canon in fallback_store:
            content = str(fallback_store[canon])
        else:
            return None, _rag_block(f"RAG blocked: document '{canon}' not found", span=canon)

        verified_docs.append(
            RetrievedDocument(
                doc_id=canon,
                source=canon,
                content=content,
                metadata={"origin": "server_store"},
                source_verified=True,
                session_id=conversation_id,
                owner_user_id=identity.user_id,
            )
        )

    return verified_docs, None
