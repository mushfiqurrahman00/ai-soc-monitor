"""Pydantic v2 schemas for append-only audit log responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.models.audit_log import AuditOutcome


class AuditLogResponse(BaseModel):
    """Public representation of an audit log record (omits internal DB id)."""

    model_config = ConfigDict(from_attributes=True)

    audit_id: str
    timestamp: datetime
    actor_type: str
    actor_id: str | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    outcome: AuditOutcome
    source_ip: str | None = None
    details: dict[str, Any] | None = None


class AuditLogListResponse(BaseModel):
    """Paginated list of matching audit log entries."""

    items: list[AuditLogResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool
