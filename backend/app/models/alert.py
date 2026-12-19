"""SQLAlchemy ORM model for security alerts and alert-event associations."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import CheckConstraint, Column, ForeignKey, Integer, JSON, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base
from backend.app.db.types import UTCDateTime, utc_now
from backend.app.models.security_event import EventSeverity, EventStatus

if TYPE_CHECKING:
    from backend.app.models.security_event import SecurityEvent


def _generate_alert_id() -> str:
    return f"ALT-{uuid.uuid4().hex[:16]}"


def _sql_in_values(enum_cls: type[EventSeverity] | type[EventStatus]) -> str:
    return ", ".join(f"'{member.value}'" for member in enum_cls)


# Many-to-many link table preserving event history without duplicating raw logs.
alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", Integer, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column(
        "security_event_id",
        Integer,
        ForeignKey("security_events.id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    ),
)


class Alert(Base):
    """Represents a deduplicated detection alert linked to triggering security events."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            f"severity IN ({_sql_in_values(EventSeverity)})",
            name="ck_alerts_severity",
        ),
        CheckConstraint(
            f"status IN ({_sql_in_values(EventStatus)})",
            name="ck_alerts_status",
        ),
        CheckConstraint("occurrence_count >= 1", name="ck_alerts_occurrence_count_positive"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        default=_generate_alert_id,
        nullable=False,
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(20),
        default=EventStatus.NEW.value,
        index=True,
        nullable=False,
    )
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), index=True, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime(), index=True, nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
    source_hostname: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # Deterministic rule + entity + window bucket hash used for atomic deduplication.
    fingerprint: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)

    events: Mapped[list[SecurityEvent]] = relationship(
        "SecurityEvent",
        secondary=alert_events,
        back_populates="alerts",
        order_by="SecurityEvent.timestamp.desc()",
    )
