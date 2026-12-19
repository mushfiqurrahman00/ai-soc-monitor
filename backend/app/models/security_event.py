"""SQLAlchemy ORM model and enums for security events."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import CheckConstraint, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base
from backend.app.db.types import UTCDateTime, utc_now

if TYPE_CHECKING:
    from backend.app.models.alert import Alert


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
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now, nullable=False)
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
    alerts: Mapped[list[Alert]] = relationship(
        "Alert",
        secondary="alert_events",
        back_populates="events",
    )
