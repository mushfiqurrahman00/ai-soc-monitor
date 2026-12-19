"""SQLAlchemy ORM model for cached threat intelligence enrichments."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    ForeignKey,
    Integer,
    JSON,
    String,
    Table,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base
from backend.app.db.types import UTCDateTime, utc_now

# Many-to-many join linking alerts to shared cached indicator enrichment records.
alert_enrichments = Table(
    "alert_enrichments",
    Base.metadata,
    Column("alert_id", Integer, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column(
        "enrichment_id",
        Integer,
        ForeignKey("indicator_enrichments.id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    ),
)


class IndicatorEnrichment(Base):
    """Cached normalized reputation data for an IP, domain, or file hash.

    Provider API keys and raw log content are never stored in this table.
    """

    __tablename__ = "indicator_enrichments"
    __table_args__ = (
        UniqueConstraint(
            "indicator",
            "indicator_type",
            "provider",
            name="uq_indicator_enrichment_key",
        ),
        CheckConstraint(
            "indicator_type IN ('ip', 'domain', 'md5', 'sha1', 'sha256')",
            name="ck_indicator_enrichment_type",
        ),
        CheckConstraint(
            "verdict IN ('malicious', 'suspicious', 'clean', 'unknown')",
            name="ck_indicator_enrichment_verdict",
        ),
        CheckConstraint(
            "reputation_score >= 0 AND reputation_score <= 100",
            name="ck_indicator_enrichment_score_range",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    reputation_score: Mapped[int] = mapped_column(Integer, nullable=False)
    verdict: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    categories: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    provider: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_checked: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True, nullable=False)
