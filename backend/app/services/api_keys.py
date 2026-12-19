"""Service functions for creating, checking, and revoking API keys."""

from collections.abc import Sequence
from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.app.core.security import APIKeyScope, generate_api_key_material
from backend.app.db.types import utc_now
from backend.app.models.api_key import APIKey
from backend.app.models.audit_log import AuditOutcome
from backend.app.services.audit import record_audit_log


def is_key_usable(api_key: APIKey, *, now: datetime | None = None) -> tuple[bool, str | None]:
    """Return (usable, failure_reason) for an existing APIKey record."""

    current_time = now or utc_now()
    if api_key.revoked_at is not None:
        return False, "revoked"
    if not api_key.is_active:
        return False, "inactive"
    if api_key.expires_at is not None:
        expires_utc = (
            api_key.expires_at.replace(tzinfo=timezone.utc)
            if api_key.expires_at.tzinfo is None
            else api_key.expires_at.astimezone(timezone.utc)
        )
        if expires_utc <= current_time:
            return False, "expired"
    return True, None


def has_active_admin_key(
    db: Session,
    *,
    exclude_key_id: str | None = None,
    now: datetime | None = None,
) -> bool:
    """Return True if at least one usable administrator API key exists."""

    current_time = now or utc_now()
    query = select(APIKey).where(
        APIKey.is_active.is_(True),
        APIKey.revoked_at.is_(None),
        or_(APIKey.expires_at.is_(None), APIKey.expires_at > current_time),
    )
    if exclude_key_id is not None:
        query = query.where(APIKey.key_id != exclude_key_id)

    for candidate in db.execute(query).scalars().all():
        if APIKeyScope.ADMIN.value in (candidate.scopes or []):
            return True
    return False


def create_api_key(
    db: Session,
    *,
    name: str,
    scopes: Sequence[APIKeyScope],
    description: str | None = None,
    expires_at: datetime | None = None,
    actor_type: str = "api_key",
    actor_id: str | None = None,
    source_ip: str | None = None,
    audit_action: str = "api_key.created",
) -> tuple[APIKey, str]:
    """Create a hashed API key record and write an audit log atomically.

    Returns ``(api_key_record, plaintext_key)`` where ``plaintext_key`` must be
    displayed only once and never persisted or logged.
    """

    key_id, plaintext_key, key_hash = generate_api_key_material()
    deduped_scopes = list(dict.fromkeys(scope.value for scope in scopes))
    expires_utc = (
        expires_at.astimezone(timezone.utc)
        if expires_at is not None and expires_at.tzinfo is not None
        else expires_at
    )

    record = APIKey(
        key_id=key_id,
        key_hash=key_hash,
        name=name,
        description=description,
        scopes=deduped_scopes,
        created_at=utc_now(),
        expires_at=expires_utc,
        is_active=True,
        created_by_key_id=actor_id,
    )
    db.add(record)

    record_audit_log(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        action=audit_action,
        resource_type="api_key",
        resource_id=key_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=source_ip,
        details={
            "name": name,
            "scopes": deduped_scopes,
            "expires_at": expires_utc.isoformat() if expires_utc is not None else None,
        },
        commit=False,
    )

    db.commit()
    db.refresh(record)
    return record, plaintext_key


def revoke_api_key(
    db: Session,
    target_key: APIKey,
    *,
    actor_id: str,
    source_ip: str | None = None,
) -> APIKey:
    """Soft-revoke an API key and write an audit record atomically."""

    revoked_time = utc_now()
    target_key.is_active = False
    target_key.revoked_at = revoked_time

    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=actor_id,
        action="api_key.revoked",
        resource_type="api_key",
        resource_id=target_key.key_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=source_ip,
        details={
            "name": target_key.name,
            "revoked_at": revoked_time.isoformat(),
        },
        commit=False,
    )

    db.commit()
    db.refresh(target_key)
    return target_key
