"""SQLAlchemy ORM model and enums for security events."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Integer, JSON, String, Text, TypeDecorator
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class EventSeverity(StrEnum):
    """Allowed severity levels for ingested security events."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventStatus(StrEnum):
    """Allowed investigation workflow statuses for security events."""

    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class UTCDateTime(TypeDecorator[datetime]):
    """Store timestamps as UTC and always return timezone-aware UTC datetimes.

    SQLite strips timezone offsets when reading DATETIME values back, so this
    decorator ensures timestamps remain consistently timezone-aware in Python.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


def _utc_now() -> datetime:
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc)


def _sql_in_values(enum_cls: type[StrEnum]) -> str:
    """Format allowed StrEnum values for a SQL CHECK constraint."""

    return ", ".join(f"'{member.value}'" for member in enum_cls)


class SecurityEvent(Base):
    """Represents a single security-related event stored in the platform."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(
            f"severity IN ({_sql_in_values(EventSeverity)})",
            name="ck_security_events_severity",
        ),
        CheckConstraint(
            f"status IN ({_sql_in_values(EventStatus)})",
            name="ck_security_events_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), index=True, nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_utc_now, nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_type: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_log: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20),
        default=EventStatus.NEW.value,
        index=True,
        nullable=False,
    )
    # "metadata" is reserved on SQLAlchemy DeclarativeBase, so map the Python
    # attribute event_metadata to the database column named "metadata".
    event_metadata: Mapped[dict[str, Any] | None] = mapped_column(
        "metadata",
        JSON,
        nullable=True,
        default=None,
    )
