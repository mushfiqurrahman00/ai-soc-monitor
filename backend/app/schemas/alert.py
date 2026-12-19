"""Pydantic v2 schemas for alerts and detection rule inspection."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.models.security_event import EventSeverity, EventStatus
from backend.app.threat_intelligence.schemas import NormalizedEnrichment


class AlertEventRef(BaseModel):
    """Lightweight event reference linked to an alert (excludes raw_log)."""

    model_config = ConfigDict(from_attributes=True)

    event_id: str
    timestamp: datetime
    event_type: str
    severity: EventSeverity
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None


class AlertResponse(BaseModel):
    """Public summary representation of an alert (omits internal DB id and fingerprint)."""

    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    rule_id: str
    title: str
    description: str
    severity: EventSeverity
    status: EventStatus
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    created_at: datetime
    updated_at: datetime
    source_hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    evidence: dict[str, Any] | None = None


class AlertDetailResponse(AlertResponse):
    """Alert detail including linked security event references and cached enrichments."""

    events: list[AlertEventRef] = Field(default_factory=list)
    enrichments: list[NormalizedEnrichment] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""

    items: list[AlertResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class AlertStatusUpdate(BaseModel):
    """Payload accepted when updating an alert's investigation status."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"status": "investigating"}]},
    )

    status: EventStatus = Field(
        ...,
        description="New status: new, investigating, resolved, or false_positive.",
    )

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class DetectionRuleResponse(BaseModel):
    """Public read-only metadata for a loaded detection rule (no filesystem paths)."""

    rule_id: str
    name: str
    description: str
    severity: EventSeverity
    enabled: bool
    detection_type: str


class DetectionRuleListResponse(BaseModel):
    """List of loaded detection rules."""

    items: list[DetectionRuleResponse]
    total: int = Field(ge=0)
