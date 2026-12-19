"""Pydantic v2 schemas for security event ingestion and retrieval."""

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from backend.app.models.security_event import EventSeverity, EventStatus

EVENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
MAX_DESCRIPTION_LENGTH = 4000
MAX_RAW_LOG_LENGTH = 65536
MAX_METADATA_BYTES = 16384


def _validate_non_empty_text(value: str, field_name: str, *, lowercase: bool = False) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    if "\x00" in cleaned:
        raise ValueError(f"{field_name} must not contain null characters.")
    return cleaned.lower() if lowercase else cleaned


def _validate_optional_text(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    if "\x00" in value:
        raise ValueError(f"{field_name} must not contain null characters.")
    cleaned = value.strip()
    return cleaned or None


def _validate_ip_address(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid IPv4 or IPv6 address.") from exc


class SecurityEventCreate(BaseModel):
    """Payload accepted when ingesting a new security event."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "event_id": "EVT-2026-0001",
                    "timestamp": "2026-12-19T14:30:00Z",
                    "source": "Windows Endpoint",
                    "source_type": "endpoint",
                    "hostname": "DESKTOP-001",
                    "source_ip": "192.168.1.10",
                    "destination_ip": "8.8.8.8",
                    "username": "admin",
                    "event_type": "failed_login",
                    "severity": "medium",
                    "description": "Multiple failed login attempts detected.",
                    "raw_log": "Example raw security log message",
                    "metadata": {
                        "failed_attempts": 5,
                        "authentication_method": "password",
                    },
                }
            ]
        },
    )

    event_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Unique identifier supplied for the security event.",
    )
    timestamp: datetime = Field(
        ...,
        description="Timezone-aware timestamp when the event occurred (normalized to UTC).",
    )
    source: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Name of the system or sensor that emitted the event.",
    )
    source_type: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Category of event source (for example: endpoint, server, network, cloud).",
    )
    hostname: str | None = Field(
        default=None,
        max_length=255,
        description="Hostname of the affected device or server.",
    )
    source_ip: str | None = Field(
        default=None,
        max_length=45,
        description="Source IPv4 or IPv6 address associated with the event.",
    )
    destination_ip: str | None = Field(
        default=None,
        max_length=45,
        description="Destination IPv4 or IPv6 address associated with the event.",
    )
    username: str | None = Field(
        default=None,
        max_length=128,
        description="Username associated with the event, if applicable.",
    )
    event_type: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Normalized type of security event (for example: failed_login).",
    )
    severity: EventSeverity = Field(
        ...,
        description="Event severity: informational, low, medium, high, or critical.",
    )
    description: str | None = Field(
        default=None,
        max_length=MAX_DESCRIPTION_LENGTH,
        description="Human-readable summary of the event (treated as untrusted data).",
    )
    raw_log: str | None = Field(
        default=None,
        max_length=MAX_RAW_LOG_LENGTH,
        description="Original raw log payload stored strictly as untrusted data.",
    )
    metadata: dict[str, Any] | None = Field(
        default=None,
        description="Optional structured JSON metadata (maximum 16 KB serialized).",
    )

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, value: str) -> str:
        cleaned = _validate_non_empty_text(value, "event_id")
        if not EVENT_ID_PATTERN.fullmatch(cleaned):
            raise ValueError(
                "event_id may only contain letters, digits, dots, underscores, colons, and hyphens."
            )
        return cleaned

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "timestamp must include timezone information (for example, 'Z' or '+00:00')."
            )
        return value.astimezone(timezone.utc)

    @field_validator("source")
    @classmethod
    def validate_source(cls, value: str) -> str:
        return _validate_non_empty_text(value, "source")

    @field_validator("source_type")
    @classmethod
    def validate_source_type(cls, value: str) -> str:
        return _validate_non_empty_text(value, "source_type", lowercase=True)

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        return _validate_non_empty_text(value, "event_type", lowercase=True)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        return _validate_optional_text(value, "hostname")

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str | None) -> str | None:
        return _validate_optional_text(value, "username")

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        return _validate_optional_text(value, "description")

    @field_validator("raw_log")
    @classmethod
    def validate_raw_log(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value:
            raise ValueError("raw_log must not contain null characters.")
        return value

    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, value: str | None) -> str | None:
        return _validate_ip_address(value, "source_ip")

    @field_validator("destination_ip")
    @classmethod
    def validate_destination_ip(cls, value: str | None) -> str | None:
        return _validate_ip_address(value, "destination_ip")

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            encoded = json.dumps(value, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("metadata must be valid, finite JSON data.") from exc
        if len(encoded) > MAX_METADATA_BYTES:
            raise ValueError(
                f"metadata exceeds the maximum allowed size of {MAX_METADATA_BYTES} bytes."
            )
        return value


class SecurityEventStatusUpdate(BaseModel):
    """Payload accepted when updating a security event's status."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"status": "investigating"},
            ]
        },
    )

    status: EventStatus = Field(
        ...,
        description="New workflow status: new, investigating, resolved, or false_positive.",
    )

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class SecurityEventResponse(BaseModel):
    """Public API representation of a stored security event.

    Internal database fields (such as the integer primary key) are omitted.
    """

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    event_id: str
    timestamp: datetime
    received_at: datetime
    source: str
    source_type: str
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    event_type: str
    severity: EventSeverity
    description: str | None = None
    raw_log: str | None = None
    status: EventStatus
    metadata: dict[str, Any] | None = Field(
        default=None,
        validation_alias=AliasChoices("event_metadata", "metadata"),
        serialization_alias="metadata",
    )


class SecurityEventListResponse(BaseModel):
    """Paginated list of security events returned by the list endpoint."""

    items: list[SecurityEventResponse]
    total: int = Field(ge=0, description="Total number of matching security events.")
    limit: int = Field(ge=1, description="Maximum number of events requested per page.")
    offset: int = Field(ge=0, description="Number of matching events skipped.")
    has_more: bool = Field(description="True when more matching events exist beyond this page.")


MAX_BATCH_EVENTS = 100


class SecurityEventBatchRequest(BaseModel):
    """Batch ingestion request accepting up to 100 raw security event objects."""

    model_config = ConfigDict(extra="forbid")

    events: list[Any] = Field(
        ...,
        max_length=MAX_BATCH_EVENTS,
        description="List of security events to validate and ingest (maximum 100 per request).",
    )


class SecurityEventBatchItemResult(BaseModel):
    """Outcome for a single event within a batch ingestion request."""

    index: int = Field(ge=0, description="Zero-based index in the submitted events list.")
    event_id: str | None = Field(
        default=None,
        description="Event identifier when safely parseable, otherwise null.",
    )
    outcome: str = Field(description="One of: created, duplicate, invalid.")
    error: str | None = Field(
        default=None,
        description="Safe validation or conflict message when not created.",
    )


class SecurityEventBatchResponse(BaseModel):
    """Summary and per-item outcomes for a batch ingestion request."""

    total_submitted: int = Field(ge=0)
    created: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    invalid: int = Field(ge=0)
    results: list[SecurityEventBatchItemResult]
