"""Reusable FastAPI dependencies for authentication, authorization, and DB sessions."""

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import (
    APIKeyScope,
    parse_api_key_id,
    run_dummy_hash_verification,
    verify_api_key_hash,
)
from backend.app.db.session import get_db
from backend.app.db.types import utc_now
from backend.app.models.api_key import APIKey
from backend.app.models.audit_log import AuditOutcome
from backend.app.services.api_keys import is_key_usable
from backend.app.services.audit import record_audit_log

DbSession = Annotated[Session, Depends(get_db)]

# auto_error=False ensures missing keys return 401 (not 403) and are audit-logged.
_api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="API key issued by an administrator in the format aisoc.<key_id>.<secret>.",
)

_AUTH_ERROR_DETAIL = "Authentication required. Invalid or missing API key."


def get_client_ip(request: Request) -> str | None:
    """Return the direct peer IP without trusting spoofable forwarding headers."""

    if request.client is None or not request.client.host:
        return None
    return request.client.host[:45]


def _fail_auth(
    db: Session,
    *,
    source_ip: str | None,
    reason: str,
    actor_id: str | None = None,
    path: str | None = None,
) -> None:
    record_audit_log(
        db,
        actor_type="api_key" if actor_id else "anonymous",
        actor_id=actor_id,
        action="auth.failed",
        resource_type="auth",
        resource_id=actor_id,
        outcome=AuditOutcome.FAILURE,
        source_ip=source_ip,
        details={"reason": reason, "path": path},
        commit=True,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=_AUTH_ERROR_DETAIL,
        headers={"WWW-Authenticate": "ApiKey"},
    )


def get_current_api_key(
    request: Request,
    db: DbSession,
    raw_api_key: Annotated[str | None, Security(_api_key_header)],
) -> APIKey:
    """Validate the X-API-Key header and return the active APIKey record."""

    source_ip = get_client_ip(request)
    path = request.url.path

    if not raw_api_key:
        _fail_auth(db, source_ip=source_ip, reason="missing_key", path=path)
    assert raw_api_key is not None

    key_id = parse_api_key_id(raw_api_key)
    if key_id is None:
        run_dummy_hash_verification(raw_api_key)
        _fail_auth(db, source_ip=source_ip, reason="invalid_format", path=path)

    api_key = db.execute(select(APIKey).where(APIKey.key_id == key_id)).scalar_one_or_none()
    if api_key is None:
        run_dummy_hash_verification(raw_api_key)
        _fail_auth(db, source_ip=source_ip, reason="unknown_key", path=path)
    assert api_key is not None

    if not verify_api_key_hash(raw_api_key, api_key.key_hash):
        _fail_auth(
            db,
            source_ip=source_ip,
            reason="invalid_secret",
            actor_id=api_key.key_id,
            path=path,
        )

    usable, failure_reason = is_key_usable(api_key)
    if not usable:
        _fail_auth(
            db,
            source_ip=source_ip,
            reason=failure_reason or "unusable",
            actor_id=api_key.key_id,
            path=path,
        )

    api_key.last_used_at = utc_now()
    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=api_key.key_id,
        action="auth.succeeded",
        resource_type="auth",
        resource_id=api_key.key_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=source_ip,
        details={"method": request.method, "path": path},
        commit=True,
    )
    return api_key


def require_scope(required_scope: APIKeyScope) -> Callable[..., APIKey]:
    """Build a FastAPI dependency that enforces an explicit API key scope."""

    def _enforce_scope(
        request: Request,
        db: DbSession,
        api_key: Annotated[APIKey, Depends(get_current_api_key)],
    ) -> APIKey:
        granted_scopes = set(api_key.scopes or [])
        if required_scope.value not in granted_scopes:
            record_audit_log(
                db,
                actor_type="api_key",
                actor_id=api_key.key_id,
                action="auth.forbidden",
                resource_type="auth",
                resource_id=api_key.key_id,
                outcome=AuditOutcome.DENIED,
                source_ip=get_client_ip(request),
                details={"required_scope": required_scope.value, "path": request.url.path},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return api_key

    return _enforce_scope
