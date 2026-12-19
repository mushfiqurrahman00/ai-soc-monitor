"""Append-only audit logging service helpers."""

from typing import Any

from sqlalchemy.orm import Session

from backend.app.db.types import utc_now
from backend.app.models.audit_log import AuditLog, AuditOutcome

_MAX_SOURCE_IP_LEN = 45
_MAX_RESOURCE_ID_LEN = 128
_MAX_ACTOR_ID_LEN = 128


def _safe_truncate(value: str | None, max_len: int) -> str | None:
    if value is None:
        return None
    cleaned = value.replace("\x00", "").strip()
    if not cleaned:
        return None
    return cleaned[:max_len]


def record_audit_log(
    db: Session,
    *,
    actor_type: str,
    action: str,
    resource_type: str,
    outcome: AuditOutcome,
    actor_id: str | None = None,
    resource_id: str | None = None,
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """Create and persist an audit log record.

    Callers must never pass plaintext API keys, password secrets, key hashes,
    or raw log payloads into ``details``.
    """

    entry = AuditLog(
        timestamp=utc_now(),
        actor_type=_safe_truncate(actor_type, 32) or "unknown",
        actor_id=_safe_truncate(actor_id, _MAX_ACTOR_ID_LEN),
        action=_safe_truncate(action, 64) or "unknown",
        resource_type=_safe_truncate(resource_type, 64) or "unknown",
        resource_id=_safe_truncate(resource_id, _MAX_RESOURCE_ID_LEN),
        outcome=outcome.value,
        source_ip=_safe_truncate(source_ip, _MAX_SOURCE_IP_LEN),
        details=details,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
