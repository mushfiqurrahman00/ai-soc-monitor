"""Deterministic rule-based detection engine with bounded queries and deduplication."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from sqlalchemy import ColumnElement, func, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.db.types import utc_now
from backend.app.detection.evaluator import (
    MAX_EVIDENCE_EVENT_IDS,
    build_evidence,
    collect_distinct_values,
    compute_fingerprint,
    compute_fingerprint_prefix,
    event_matches_rule,
    extract_group_values,
)
from backend.app.detection.registry import RuleRegistry
from backend.app.detection.rule_loader import DetectionRule, DetectionType
from backend.app.models.alert import Alert, alert_events
from backend.app.models.audit_log import AuditOutcome
from backend.app.models.security_event import EventStatus, SecurityEvent
from backend.app.services.audit import record_audit_log

MAX_WINDOW_EVENTS = 1000
ACTIVE_ALERT_STATUSES: tuple[str, ...] = (
    EventStatus.NEW.value,
    EventStatus.INVESTIGATING.value,
)


def _group_filter_conditions(
    rule: DetectionRule,
    group_values: dict[str, str | None],
) -> list[ColumnElement[bool]]:
    """Build parameterized SQLAlchemy filters matching one rule's grouping entity."""

    column_map = {
        "hostname": SecurityEvent.hostname,
        "username": SecurityEvent.username,
        "source_ip": SecurityEvent.source_ip,
        "destination_ip": SecurityEvent.destination_ip,
        "source": SecurityEvent.source,
        "source_type": SecurityEvent.source_type,
    }
    case_insensitive_fields = {"hostname", "username", "source", "source_type"}
    conditions: list[ColumnElement[bool]] = []

    for field_name in rule.group_by:
        column = column_map[field_name]
        value = group_values.get(field_name)
        if value is None:
            conditions.append(column.is_(None))
        elif field_name in case_insensitive_fields:
            conditions.append(func.lower(column) == value)
        else:
            conditions.append(column == value)

    return conditions


class DetectionEngine:
    """Evaluates security events against declarative rules and persists alerts."""

    def __init__(self, registry: RuleRegistry) -> None:
        self.registry = registry

    def evaluate_event(self, db: Session, event: SecurityEvent) -> list[Alert]:
        """Evaluate one persisted SecurityEvent and return created or updated alerts."""

        matched_alerts: list[Alert] = []
        for rule in self.registry.matching_rules_for_event(event):
            alert = self._evaluate_rule_for_event(db, rule, event)
            if alert is not None:
                matched_alerts.append(alert)
        return matched_alerts

    def evaluate_events(self, db: Session, events: Sequence[SecurityEvent]) -> list[Alert]:
        """Evaluate multiple events chronologically and return unique affected alerts."""

        ordered = sorted(events, key=lambda item: (item.timestamp, item.id))
        touched: dict[str, Alert] = {}
        for event in ordered:
            for alert in self.evaluate_event(db, event):
                touched[alert.alert_id] = alert
        return list(touched.values())

    def _fetch_window_events(
        self,
        db: Session,
        rule: DetectionRule,
        anchor_event: SecurityEvent,
        group_values: dict[str, str | None],
    ) -> list[SecurityEvent]:
        window_start = anchor_event.timestamp - timedelta(seconds=rule.time_window_seconds)
        conditions: list[ColumnElement[bool]] = [
            SecurityEvent.event_type.in_(rule.event_types),
            SecurityEvent.timestamp >= window_start,
            SecurityEvent.timestamp <= anchor_event.timestamp,
        ]
        if rule.source_types:
            conditions.append(SecurityEvent.source_type.in_(rule.source_types))
        conditions.extend(_group_filter_conditions(rule, group_values))

        candidates = list(
            db.execute(
                select(SecurityEvent)
                .where(*conditions)
                .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
                .limit(MAX_WINDOW_EVENTS)
            )
            .scalars()
            .all()
        )
        # Re-check optional rule conditions in Python to support metadata fields safely.
        matched = [item for item in candidates if event_matches_rule(item, rule)]
        matched.sort(key=lambda item: (item.timestamp, item.id))
        return matched

    def _evaluate_rule_for_event(
        self,
        db: Session,
        rule: DetectionRule,
        anchor_event: SecurityEvent,
    ) -> Alert | None:
        group_values = extract_group_values(anchor_event, rule)

        if rule.detection_type == DetectionType.SINGLE_EVENT:
            return self._upsert_alert(
                db,
                rule=rule,
                anchor_event=anchor_event,
                matched_events=[anchor_event],
                group_values=group_values,
            )

        window_events = self._fetch_window_events(db, rule, anchor_event, group_values)
        if rule.detection_type == DetectionType.EVENT_THRESHOLD:
            if len(window_events) < rule.threshold:
                return None
            return self._upsert_alert(
                db,
                rule=rule,
                anchor_event=anchor_event,
                matched_events=window_events,
                group_values=group_values,
            )

        if rule.detection_type == DetectionType.DISTINCT_FIELD_THRESHOLD:
            assert rule.distinct_field is not None
            sample_values, distinct_count = collect_distinct_values(
                window_events, rule.distinct_field
            )
            if distinct_count < rule.threshold:
                return None
            return self._upsert_alert(
                db,
                rule=rule,
                anchor_event=anchor_event,
                matched_events=window_events,
                group_values=group_values,
                distinct_count=distinct_count,
                sample_values=sample_values,
            )

        return None

    def _find_active_alert(
        self,
        db: Session,
        *,
        rule: DetectionRule,
        group_values: dict[str, str | None],
        anchor_event: SecurityEvent,
    ) -> Alert | None:
        prefix = compute_fingerprint_prefix(rule, group_values)
        window_delta = timedelta(seconds=rule.time_window_seconds)
        window_start = anchor_event.timestamp - window_delta
        window_end = anchor_event.timestamp + window_delta

        return (
            db.execute(
                select(Alert)
                .where(
                    Alert.rule_id == rule.rule_id,
                    Alert.fingerprint.like(f"{prefix}%"),
                    Alert.status.in_(ACTIVE_ALERT_STATUSES),
                    Alert.last_seen >= window_start,
                    Alert.first_seen <= window_end,
                )
                .order_by(Alert.last_seen.desc(), Alert.id.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )

    def _link_events(
        self,
        db: Session,
        alert: Alert,
        matched_events: Sequence[SecurityEvent],
    ) -> None:
        event_pk_ids = list(dict.fromkeys(event.id for event in matched_events))
        if not event_pk_ids:
            return

        existing_links = set(
            db.execute(
                select(alert_events.c.security_event_id).where(
                    alert_events.c.alert_id == alert.id,
                    alert_events.c.security_event_id.in_(event_pk_ids),
                )
            )
            .scalars()
            .all()
        )
        new_rows = [
            {"alert_id": alert.id, "security_event_id": event_pk_id}
            for event_pk_id in event_pk_ids
            if event_pk_id not in existing_links
        ]
        if new_rows:
            db.execute(insert(alert_events), new_rows)

        # Deriving occurrence_count from unique linked events guarantees idempotency.
        alert.occurrence_count = db.execute(
            select(func.count())
            .select_from(alert_events)
            .where(alert_events.c.alert_id == alert.id)
        ).scalar_one()

    @staticmethod
    def _merge_evidence(
        existing_evidence: dict[str, Any] | None,
        new_evidence: dict[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(existing_evidence, dict):
            return new_evidence

        merged = dict(new_evidence)
        old_ids = existing_evidence.get("matched_event_ids") or []
        new_ids = new_evidence.get("matched_event_ids") or []
        merged["matched_event_ids"] = list(dict.fromkeys([*old_ids, *new_ids]))[
            -MAX_EVIDENCE_EVENT_IDS:
        ]

        old_count = existing_evidence.get("distinct_count")
        new_count = new_evidence.get("distinct_count")
        if isinstance(old_count, int) and isinstance(new_count, int):
            merged["distinct_count"] = max(old_count, new_count)
        return merged

    def _upsert_alert(
        self,
        db: Session,
        *,
        rule: DetectionRule,
        anchor_event: SecurityEvent,
        matched_events: Sequence[SecurityEvent],
        group_values: dict[str, str | None],
        distinct_count: int | None = None,
        sample_values: list[Any] | None = None,
    ) -> Alert:
        first_seen = min(event.timestamp for event in matched_events)
        last_seen = max(event.timestamp for event in matched_events)
        evidence = build_evidence(
            rule,
            matched_events,
            group_values,
            distinct_count=distinct_count,
            sample_values=sample_values,
        )

        existing = self._find_active_alert(
            db,
            rule=rule,
            group_values=group_values,
            anchor_event=anchor_event,
        )
        if existing is not None:
            existing.first_seen = min(existing.first_seen, first_seen)
            existing.last_seen = max(existing.last_seen, last_seen)
            existing.updated_at = utc_now()
            existing.evidence = self._merge_evidence(existing.evidence, evidence)
            if not existing.source_hostname and anchor_event.hostname:
                existing.source_hostname = anchor_event.hostname
            if not existing.source_ip and anchor_event.source_ip:
                existing.source_ip = anchor_event.source_ip
            if not existing.destination_ip and anchor_event.destination_ip:
                existing.destination_ip = anchor_event.destination_ip
            self._link_events(db, existing, matched_events)
            db.flush()
            return existing

        fingerprint = compute_fingerprint(rule, group_values, anchor_event.timestamp)
        alert = Alert(
            rule_id=rule.rule_id,
            title=rule.alert_title,
            description=rule.alert_description,
            severity=rule.severity.value,
            status=EventStatus.NEW.value,
            first_seen=first_seen,
            last_seen=last_seen,
            occurrence_count=max(1, len({event.id for event in matched_events})),
            source_hostname=anchor_event.hostname,
            source_ip=anchor_event.source_ip,
            destination_ip=anchor_event.destination_ip,
            evidence=evidence,
            fingerprint=fingerprint,
        )

        try:
            with db.begin_nested():
                db.add(alert)
                db.flush()
        except IntegrityError:
            # Handle race condition or existing record sharing the same window fingerprint.
            winner = db.execute(
                select(Alert).where(Alert.fingerprint == fingerprint)
            ).scalar_one()
            if winner.status in ACTIVE_ALERT_STATUSES:
                winner.first_seen = min(winner.first_seen, first_seen)
                winner.last_seen = max(winner.last_seen, last_seen)
                winner.updated_at = utc_now()
                winner.evidence = self._merge_evidence(winner.evidence, evidence)
                self._link_events(db, winner, matched_events)
                db.flush()
            return winner

        self._link_events(db, alert, matched_events)
        record_audit_log(
            db,
            actor_type="system",
            actor_id="detection_engine",
            action="alert.created",
            resource_type="alert",
            resource_id=alert.alert_id,
            outcome=AuditOutcome.SUCCESS,
            source_ip=None,
            details={"rule_id": rule.rule_id, "severity": rule.severity.value},
            commit=False,
        )
        db.flush()
        return alert
