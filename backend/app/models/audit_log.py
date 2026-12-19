"""SQLAlchemy ORM model for append-only platform audit logs."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base
from backend.app.db.types import UTCDateTime, utc_now


class AuditOutcome(StrEnum):
    """Recorded result of an audited platform action."""

    SUCCESS = "success"
    FAILURE = "failure"
    PARTIAL = "partial"
    DENIED = "denied"


def _generate_audit_id() -> str:
    return f"AUD-{uuid.uuid4().hex[:16]}"


def _sql_in_values(enum_cls: type[StrEnum]) -> str:
    return ", ".join(f"'{member.value}'" for member in enum_cls)


class AuditLog(Base):
    """Immutable audit record capturing security and administrative actions."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            f"outcome IN ({_sql_in_values(AuditOutcome)})",
            name="ck_audit_logs_outcome",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        default=_generate_audit_id,
        nullable=False,
    )
    timestamp: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        default=utc_now,
        index=True,
        nullable=False,
    )
    actor_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
