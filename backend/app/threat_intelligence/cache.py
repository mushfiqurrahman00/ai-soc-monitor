"""SQLite caching helpers for IndicatorEnrichment records and alert links."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.db.types import utc_now
from backend.app.models.indicator_enrichment import IndicatorEnrichment, alert_enrichments
from backend.app.threat_intelligence.mock_provider import SIMULATED_NOTICE
from backend.app.threat_intelligence.schemas import IndicatorType, NormalizedEnrichment, Verdict


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def enrichment_model_to_schema(
    record: IndicatorEnrichment,
    *,
    cached: bool,
) -> NormalizedEnrichment:
    return NormalizedEnrichment(
        indicator=record.indicator,
        indicator_type=IndicatorType(record.indicator_type),
        reputation_score=record.reputation_score,
        verdict=Verdict(record.verdict),
        categories=list(record.categories or []),
        tags=list(record.tags or []),
        provider=record.provider,
        is_mock=record.is_mock,
        last_checked=_ensure_utc(record.last_checked),
        expires_at=_ensure_utc(record.expires_at),
        cached=cached,
        simulated_notice=SIMULATED_NOTICE if record.is_mock else None,
    )


def get_fresh_cached_enrichment(
    db: Session,
    *,
    indicator: str,
    indicator_type: IndicatorType,
    provider_name: str,
    now: datetime | None = None,
) -> IndicatorEnrichment | None:
    """Return a cached enrichment entry only when it has not expired."""

    current_time = now or utc_now()
    return db.execute(
        select(IndicatorEnrichment).where(
            IndicatorEnrichment.indicator == indicator,
            IndicatorEnrichment.indicator_type == indicator_type.value,
            IndicatorEnrichment.provider == provider_name,
            IndicatorEnrichment.expires_at > current_time,
        )
    ).scalar_one_or_none()


def upsert_enrichment_cache(
    db: Session,
    result: NormalizedEnrichment,
) -> IndicatorEnrichment:
    """Insert or refresh an indicator enrichment row without creating duplicates."""

    existing = db.execute(
        select(IndicatorEnrichment).where(
            IndicatorEnrichment.indicator == result.indicator,
            IndicatorEnrichment.indicator_type == result.indicator_type.value,
            IndicatorEnrichment.provider == result.provider,
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.reputation_score = result.reputation_score
        existing.verdict = result.verdict.value
        existing.categories = list(result.categories)
        existing.tags = list(result.tags)
        existing.is_mock = result.is_mock
        existing.last_checked = _ensure_utc(result.last_checked)
        existing.expires_at = _ensure_utc(result.expires_at)
        db.flush()
        return existing

    record = IndicatorEnrichment(
        indicator=result.indicator,
        indicator_type=result.indicator_type.value,
        reputation_score=result.reputation_score,
        verdict=result.verdict.value,
        categories=list(result.categories),
        tags=list(result.tags),
        provider=result.provider,
        is_mock=result.is_mock,
        last_checked=_ensure_utc(result.last_checked),
        expires_at=_ensure_utc(result.expires_at),
    )

    try:
        with db.begin_nested():
            db.add(record)
            db.flush()
        return record
    except IntegrityError:
        winner = db.execute(
            select(IndicatorEnrichment).where(
                IndicatorEnrichment.indicator == result.indicator,
                IndicatorEnrichment.indicator_type == result.indicator_type.value,
                IndicatorEnrichment.provider == result.provider,
            )
        ).scalar_one()
        winner.reputation_score = result.reputation_score
        winner.verdict = result.verdict.value
        winner.categories = list(result.categories)
        winner.tags = list(result.tags)
        winner.is_mock = result.is_mock
        winner.last_checked = _ensure_utc(result.last_checked)
        winner.expires_at = _ensure_utc(result.expires_at)
        db.flush()
        return winner


def link_alert_enrichment(db: Session, alert_pk_id: int, enrichment_pk_id: int) -> None:
    """Create an idempotent association between an alert and a cached enrichment row."""

    exists = db.execute(
        select(alert_enrichments.c.enrichment_id).where(
            alert_enrichments.c.alert_id == alert_pk_id,
            alert_enrichments.c.enrichment_id == enrichment_pk_id,
        )
    ).first()
    if exists is None:
        db.execute(
            insert(alert_enrichments).values(alert_id=alert_pk_id, enrichment_id=enrichment_pk_id)
        )


def get_alert_enrichment_records(db: Session, alert_pk_id: int) -> list[IndicatorEnrichment]:
    """Fetch enrichment rows linked to an alert ordered highest risk first."""

    return list(
        db.execute(
            select(IndicatorEnrichment)
            .join(alert_enrichments, alert_enrichments.c.enrichment_id == IndicatorEnrichment.id)
            .where(alert_enrichments.c.alert_id == alert_pk_id)
            .order_by(IndicatorEnrichment.reputation_score.desc(), IndicatorEnrichment.indicator.asc())
        )
        .scalars()
        .all()
    )
