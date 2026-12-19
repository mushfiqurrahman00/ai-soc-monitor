"""Service layer connecting post-commit ingestion events to the detection engine."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.session import get_session_factory
from backend.app.db.types import utc_now
from backend.app.detection.engine import DetectionEngine
from backend.app.detection.registry import RuleRegistry, get_rule_registry
from backend.app.models.alert import Alert
from backend.app.models.audit_log import AuditOutcome
from backend.app.models.security_event import EventStatus, SecurityEvent
from backend.app.services.audit import record_audit_log

logger = logging.getLogger(__name__)


def run_detection_for_event_ids(
    event_ids: Sequence[str],
    *,
    db: Session | None = None,
    registry: RuleRegistry | None = None,
) -> list[str]:
    """Evaluate newly committed events by event_id and return touched alert_ids.

    When ``db`` is omitted, opens an isolated short-lived session so detection
    failures can never interfere with the already-committed ingestion transaction.
    """

    unique_ids = list(dict.fromkeys(event_ids))
    if not unique_ids:
        return []

    active_registry = registry or get_rule_registry()
    engine = DetectionEngine(active_registry)

    if db is not None:
        events = list(
            db.execute(select(SecurityEvent).where(SecurityEvent.event_id.in_(unique_ids)))
            .scalars()
            .all()
        )
        alerts = engine.evaluate_events(db, events)
        return [alert.alert_id for alert in alerts]

    with get_session_factory()() as detection_db:
        try:
            events = list(
                detection_db.execute(
                    select(SecurityEvent).where(SecurityEvent.event_id.in_(unique_ids))
                )
                .scalars()
                .all()
            )
            alerts = engine.evaluate_events(detection_db, events)
            alert_ids = [alert.alert_id for alert in alerts]
            detection_db.commit()
            return alert_ids
        except Exception:
            detection_db.rollback()
            raise


def safe_run_detection_after_commit(event_ids: Sequence[str]) -> None:
    """Trigger synchronous detection safely after ingestion commit.

    Logs only the exception class name so secrets or raw logs are never leaked.
    """

    if not event_ids:
        return
    try:
        run_detection_for_event_ids(event_ids)
    except Exception as exc:
        logger.error("Post-commit detection evaluation failed: %s", type(exc).__name__)


def update_alert_status(
    db: Session,
    alert: Alert,
    *,
    new_status: EventStatus,
    actor_id: str,
    source_ip: str | None = None,
) -> Alert:
    """Update an alert's triage status and record the transition in audit_logs."""

    old_status = alert.status
    alert.status = new_status.value
    alert.updated_at = utc_now()

    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=actor_id,
        action="alert.status_updated",
        resource_type="alert",
        resource_id=alert.alert_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=source_ip,
        details={
            "rule_id": alert.rule_id,
            "old_status": old_status,
            "new_status": new_status.value,
        },
        commit=False,
    )
    db.commit()
    db.refresh(alert)
    return alert
