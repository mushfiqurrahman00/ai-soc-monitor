"""Service layer for safely extracting indicators and enriching security alerts."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.alert import Alert, alert_events
from backend.app.models.audit_log import AuditOutcome
from backend.app.models.security_event import SecurityEvent
from backend.app.services.audit import record_audit_log
from backend.app.threat_intelligence.base import ThreatIntelError
from backend.app.threat_intelligence.cache import (
    enrichment_model_to_schema,
    get_alert_enrichment_records,
    link_alert_enrichment,
)
from backend.app.threat_intelligence.manager import ThreatIntelManager, get_threat_intel_manager
from backend.app.threat_intelligence.schemas import (
    AlertEnrichmentResponse,
    EnrichmentFailure,
    IndicatorType,
    NormalizedEnrichment,
    classify_hash_value,
    normalize_and_validate_indicator,
)

logger = logging.getLogger(__name__)

MAX_LINKED_EVENTS_FOR_EXTRACTION = 100
MAX_INDICATORS_PER_ALERT = 50
MAX_LIST_VALUES_PER_KEY = 25

# Strict allowlist prevents raw_log, usernames, descriptions, passwords, or arbitrary
# customer metadata fields from ever being inspected or sent to any provider.
_IP_META_KEYS = frozenset({"ip", "remote_ip", "indicator_ip"})
_DOMAIN_META_KEYS = frozenset({"domain", "domains", "query_domain", "fqdn", "dest_domain"})
_HASH_META_KEYS: dict[str, IndicatorType | None] = {
    "md5": IndicatorType.MD5,
    "sha1": IndicatorType.SHA1,
    "sha256": IndicatorType.SHA256,
    "file_hash": None,
    "hash": None,
}


def _iter_strings(raw_value: Any) -> list[str]:
    if isinstance(raw_value, str):
        return [raw_value]
    if isinstance(raw_value, list):
        return [item for item in raw_value[:MAX_LIST_VALUES_PER_KEY] if isinstance(item, str)]
    return []


def _try_add_indicator(
    seen: set[tuple[IndicatorType, str]],
    ordered: list[tuple[str, IndicatorType]],
    raw_value: str,
    indicator_type: IndicatorType,
) -> None:
    if len(ordered) >= MAX_INDICATORS_PER_ALERT:
        return
    try:
        normalized = normalize_and_validate_indicator(raw_value, indicator_type)
    except ValueError:
        return
    key = (indicator_type, normalized)
    if key not in seen:
        seen.add(key)
        ordered.append((normalized, indicator_type))


def _extract_from_metadata(
    meta: dict[str, Any],
    seen: set[tuple[IndicatorType, str]],
    ordered: list[tuple[str, IndicatorType]],
) -> None:
    for key in _IP_META_KEYS:
        if key in meta:
            for raw_val in _iter_strings(meta[key]):
                _try_add_indicator(seen, ordered, raw_val, IndicatorType.IP)

    for key in _DOMAIN_META_KEYS:
        if key in meta:
            for raw_val in _iter_strings(meta[key]):
                _try_add_indicator(seen, ordered, raw_val, IndicatorType.DOMAIN)

    for key, forced_type in _HASH_META_KEYS.items():
        if key not in meta:
            continue
        for raw_val in _iter_strings(meta[key]):
            if forced_type is not None:
                _try_add_indicator(seen, ordered, raw_val, forced_type)
            else:
                classified = classify_hash_value(raw_val)
                if classified is not None:
                    normalized_hash, hash_type = classified
                    _try_add_indicator(seen, ordered, normalized_hash, hash_type)


def extract_indicators_for_alert(
    alert: Alert,
    linked_events: Sequence[SecurityEvent],
) -> list[tuple[str, IndicatorType]]:
    """Extract deduplicated, validated indicators strictly from allowlisted fields.

    Never reads ``raw_log``, ``description``, ``username``, ``hostname``, or
    unwhitelisted metadata keys.
    """

    seen: set[tuple[IndicatorType, str]] = set()
    ordered: list[tuple[str, IndicatorType]] = []

    for ip_value in (alert.source_ip, alert.destination_ip):
        if isinstance(ip_value, str):
            _try_add_indicator(seen, ordered, ip_value, IndicatorType.IP)

    for event in linked_events:
        for ip_value in (event.source_ip, event.destination_ip):
            if isinstance(ip_value, str):
                _try_add_indicator(seen, ordered, ip_value, IndicatorType.IP)
        if isinstance(event.event_metadata, dict):
            _extract_from_metadata(event.event_metadata, seen, ordered)
        if len(ordered) >= MAX_INDICATORS_PER_ALERT:
            break

    return ordered


def _load_linked_events(db: Session, alert_pk_id: int) -> list[SecurityEvent]:
    return list(
        db.execute(
            select(SecurityEvent)
            .join(alert_events, alert_events.c.security_event_id == SecurityEvent.id)
            .where(alert_events.c.alert_id == alert_pk_id)
            .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
            .limit(MAX_LINKED_EVENTS_FOR_EXTRACTION)
        )
        .scalars()
        .all()
    )


def get_alert_enrichments_safe(db: Session, alert_pk_id: int) -> list[NormalizedEnrichment]:
    """Read already-cached alert enrichments without ever breaking alert retrieval."""

    try:
        records = get_alert_enrichment_records(db, alert_pk_id)
        return [enrichment_model_to_schema(rec, cached=True) for rec in records]
    except Exception as exc:
        logger.error("Failed to load cached enrichments: %s", type(exc).__name__)
        return []


def get_alert_enrichment_response(db: Session, alert: Alert) -> AlertEnrichmentResponse:
    """Return persisted enrichments currently linked to an alert."""

    enrichments = get_alert_enrichments_safe(db, alert.id)
    return AlertEnrichmentResponse(
        alert_id=alert.alert_id,
        total_indicators=len(enrichments),
        enriched_count=0,
        cached_count=len(enrichments),
        failed_count=0,
        enrichments=enrichments,
        failures=[],
    )


def enrich_alert(
    db: Session,
    alert: Alert,
    *,
    actor_id: str,
    source_ip: str | None = None,
    force_refresh: bool = False,
    manager: ThreatIntelManager | None = None,
) -> AlertEnrichmentResponse:
    """Extract allowlisted indicators for an alert, enrich them, and persist links."""

    active_manager = manager or get_threat_intel_manager()
    linked_events = _load_linked_events(db, alert.id)
    indicators = extract_indicators_for_alert(alert, linked_events)

    enrichments: list[NormalizedEnrichment] = []
    failures: list[EnrichmentFailure] = []
    enriched_count = 0
    cached_count = 0

    for indicator_value, indicator_type in indicators:
        try:
            result, enrichment_pk_id = active_manager.lookup(
                db,
                indicator_value,
                indicator_type,
                force_refresh=force_refresh,
                commit=False,
            )
            link_alert_enrichment(db, alert.id, enrichment_pk_id)
            enrichments.append(result)
            if result.cached:
                cached_count += 1
            else:
                enriched_count += 1
        except ThreatIntelError as exc:
            logger.error("Threat intel provider error for %s: %s", indicator_type.value, type(exc).__name__)
            failures.append(
                EnrichmentFailure(
                    indicator=indicator_value,
                    indicator_type=indicator_type,
                    provider=active_manager.provider.name,
                    error=str(exc)[:200] or "Provider lookup failed.",
                )
            )
        except Exception as exc:
            logger.error("Unexpected enrichment error for %s: %s", indicator_type.value, type(exc).__name__)
            failures.append(
                EnrichmentFailure(
                    indicator=indicator_value,
                    indicator_type=indicator_type,
                    provider=active_manager.provider.name,
                    error="Indicator enrichment failed unexpectedly.",
                )
            )

    if failures and not enrichments:
        outcome = AuditOutcome.FAILURE
    elif failures:
        outcome = AuditOutcome.PARTIAL
    else:
        outcome = AuditOutcome.SUCCESS

    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=actor_id,
        action="alert.enriched",
        resource_type="alert",
        resource_id=alert.alert_id,
        outcome=outcome,
        source_ip=source_ip,
        details={
            "provider": active_manager.provider.name,
            "total_indicators": len(indicators),
            "enriched_count": enriched_count,
            "cached_count": cached_count,
            "failed_count": len(failures),
        },
        commit=False,
    )
    db.commit()

    return AlertEnrichmentResponse(
        alert_id=alert.alert_id,
        total_indicators=len(indicators),
        enriched_count=enriched_count,
        cached_count=cached_count,
        failed_count=len(failures),
        enrichments=enrichments,
        failures=failures,
    )
