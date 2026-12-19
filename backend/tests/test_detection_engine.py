"""Model and engine tests for rule-based detection, deduplication, and relationships."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.app.db.session import create_db_engine, init_db
from backend.app.detection.engine import DetectionEngine
from backend.app.detection.registry import RuleRegistry, get_rule_registry
from backend.app.detection.rule_loader import DetectionRule
from backend.app.models.alert import Alert, alert_events
from backend.app.models.security_event import EventSeverity, EventStatus, SecurityEvent


def _make_session_factory(tmp_path: Path):
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'det_test.db').as_posix()}")
    init_db(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _add_event(
    db,
    *,
    event_id: str,
    event_type: str,
    timestamp: datetime,
    hostname: str = "WIN-01",
    username: str | None = "alice",
    source_ip: str | None = "192.0.2.10",
    destination_ip: str | None = "10.10.1.5",
    source_type: str = "endpoint",
    severity: str = "medium",
    raw_log: str | None = "SECRET_RAW_LOG_DATA",
    metadata: dict | None = None,
) -> SecurityEvent:
    ev = SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source="Test Sensor",
        source_type=source_type,
        hostname=hostname,
        username=username,
        source_ip=source_ip,
        destination_ip=destination_ip,
        event_type=event_type,
        severity=severity,
        raw_log=raw_log,
        event_metadata=metadata,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def test_alert_model_constraints_and_many_to_many_relationship(tmp_path: Path) -> None:
    engine, sf = _make_session_factory(tmp_path)
    ts = datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc)
    try:
        with sf() as db:
            e1 = _add_event(db, event_id="EVT-M-1", event_type="failed_login", timestamp=ts)
            e2 = _add_event(db, event_id="EVT-M-2", event_type="failed_login", timestamp=ts)

            a1 = Alert(
                alert_id="ALT-UNIQUE-1",
                rule_id="SOC-AUTH-001",
                title="Test Alert 1",
                description="Desc",
                severity=EventSeverity.HIGH.value,
                status=EventStatus.NEW.value,
                first_seen=ts,
                last_seen=ts,
                occurrence_count=2,
                fingerprint="fp-unique-1",
            )
            a2 = Alert(
                alert_id="ALT-UNIQUE-2",
                rule_id="SOC-CUSTOM-2",
                title="Test Alert 2",
                description="Desc",
                severity=EventSeverity.MEDIUM.value,
                status=EventStatus.NEW.value,
                first_seen=ts,
                last_seen=ts,
                occurrence_count=1,
                fingerprint="fp-unique-2",
            )
            a1.events.extend([e1, e2])
            a2.events.append(e1)
            db.add_all([a1, a2])
            db.commit()

            # Verify UTC timestamps and bidirectional M2M relationship.
            loaded_alert = db.execute(select(Alert).where(Alert.alert_id == "ALT-UNIQUE-1")).scalar_one()
            assert loaded_alert.first_seen.tzinfo == timezone.utc
            assert loaded_alert.created_at.tzinfo == timezone.utc
            assert {ev.event_id for ev in loaded_alert.events} == {"EVT-M-1", "EVT-M-2"}

            loaded_event = db.execute(select(SecurityEvent).where(SecurityEvent.event_id == "EVT-M-1")).scalar_one()
            assert {al.alert_id for al in loaded_event.alerts} == {"ALT-UNIQUE-1", "ALT-UNIQUE-2"}

            # Duplicate alert_id rejected.
            db.add(
                Alert(
                    alert_id="ALT-UNIQUE-1",
                    rule_id="SOC-AUTH-001",
                    title="Dup",
                    description="Dup",
                    severity="low",
                    first_seen=ts,
                    last_seen=ts,
                    fingerprint="fp-different",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # Duplicate fingerprint rejected.
            db.add(
                Alert(
                    alert_id="ALT-DIFF-ID",
                    rule_id="SOC-AUTH-001",
                    title="Dup FP",
                    description="Dup FP",
                    severity="low",
                    first_seen=ts,
                    last_seen=ts,
                    fingerprint="fp-unique-1",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()


def test_brute_force_threshold_dedup_window_and_entity_isolation(tmp_path: Path) -> None:
    engine, sf = _make_session_factory(tmp_path)
    det = DetectionEngine(get_rule_registry())
    base = datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc)

    try:
        with sf() as db:
            # Events 1..4 do not trigger SOC-AUTH-001.
            for idx in range(4):
                ev = _add_event(
                    db,
                    event_id=f"EVT-BF-{idx}",
                    event_type="failed_login",
                    timestamp=base + timedelta(seconds=idx * 20),
                )
                assert det.evaluate_event(db, ev) == []
                db.commit()
            assert db.execute(select(func.count(Alert.id))).scalar_one() == 0

            # 5th event triggers exactly 1 high alert linked to all 5 events.
            ev5 = _add_event(
                db,
                event_id="EVT-BF-4",
                event_type="failed_login",
                timestamp=base + timedelta(seconds=80),
            )
            alerts = det.evaluate_event(db, ev5)
            db.commit()
            assert len(alerts) == 1
            alert = alerts[0]
            assert alert.rule_id == "SOC-AUTH-001"
            assert alert.severity == "high"
            assert alert.occurrence_count == 5
            assert "SECRET_RAW_LOG_DATA" not in str(alert.evidence)

            # 6th event updates the existing alert instead of creating a duplicate.
            ev6 = _add_event(
                db,
                event_id="EVT-BF-5",
                event_type="failed_login",
                timestamp=base + timedelta(seconds=120),
            )
            updated = det.evaluate_event(db, ev6)
            db.commit()
            assert len(updated) == 1
            assert updated[0].alert_id == alert.alert_id
            assert updated[0].occurrence_count == 6
            assert updated[0].last_seen == ev6.timestamp

            # Re-evaluating ev6 is idempotent and does not inflate occurrence_count.
            det.evaluate_event(db, ev6)
            db.commit()
            db.refresh(alert)
            assert alert.occurrence_count == 6
            assert db.execute(select(func.count()).select_from(alert_events)).scalar_one() == 6

            # Different username ("bob") does not merge into alice's alert.
            for idx in range(5):
                bob_ev = _add_event(
                    db,
                    event_id=f"EVT-BOB-{idx}",
                    event_type="failed_login",
                    timestamp=base + timedelta(seconds=idx * 10),
                    username="bob",
                )
                det.evaluate_event(db, bob_ev)
                db.commit()
            assert db.execute(select(func.count(Alert.id))).scalar_one() == 2

            # Events spread outside the 5-minute sliding window must not trigger.
            for idx in range(4):
                old_ev = _add_event(
                    db,
                    event_id=f"EVT-WIN-OLD-{idx}",
                    event_type="failed_login",
                    timestamp=base + timedelta(minutes=30, seconds=idx * 10),
                    username="charlie",
                )
                assert det.evaluate_event(db, old_ev) == []
                db.commit()
            late_ev = _add_event(
                db,
                event_id="EVT-WIN-LATE",
                event_type="failed_login",
                timestamp=base + timedelta(minutes=36),
                username="charlie",
            )
            assert det.evaluate_event(db, late_ev) == []
            db.commit()
    finally:
        engine.dispose()


def test_ssh_and_rdp_thresholds(tmp_path: Path) -> None:
    engine, sf = _make_session_factory(tmp_path)
    det = DetectionEngine(get_rule_registry())
    base = datetime(2026, 12, 19, 15, 0, 0, tzinfo=timezone.utc)

    try:
        with sf() as db:
            for event_type, expected_rule in (
                ("ssh_auth_failure", "SOC-SSH-001"),
                ("rdp_login_failure", "SOC-RDP-001"),
            ):
                for idx in range(4):
                    ev = _add_event(
                        db,
                        event_id=f"EVT-{event_type}-{idx}",
                        event_type=event_type,
                        timestamp=base + timedelta(seconds=idx * 15),
                        source_type="server",
                    )
                    assert det.evaluate_event(db, ev) == []
                    db.commit()
                ev5 = _add_event(
                    db,
                    event_id=f"EVT-{event_type}-4",
                    event_type=event_type,
                    timestamp=base + timedelta(seconds=75),
                    source_type="server",
                )
                res = det.evaluate_event(db, ev5)
                db.commit()
                assert len(res) == 1
                assert res[0].rule_id == expected_rule
                assert res[0].occurrence_count == 5
    finally:
        engine.dispose()


def test_port_scan_distinct_port_threshold_and_summary_format(tmp_path: Path) -> None:
    engine, sf = _make_session_factory(tmp_path)
    det = DetectionEngine(get_rule_registry())
    base = datetime(2026, 12, 19, 16, 0, 0, tzinfo=timezone.utc)

    try:
        with sf() as db:
            # 10 probes targeting the same port must NOT trigger.
            for idx in range(10):
                ev = _add_event(
                    db,
                    event_id=f"EVT-SAMEPORT-{idx}",
                    event_type="port_scan",
                    timestamp=base + timedelta(seconds=idx * 5),
                    source_ip="198.51.100.1",
                    source_type="network",
                    metadata={"destination_port": 80},
                )
                assert det.evaluate_event(db, ev) == []
                db.commit()

            # 10 distinct destination ports from another source IP MUST trigger SOC-NET-001.
            ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3389]
            triggered = []
            for idx, port in enumerate(ports):
                ev = _add_event(
                    db,
                    event_id=f"EVT-SCAN-{idx}",
                    event_type="port_scan",
                    timestamp=base + timedelta(seconds=idx * 5),
                    source_ip="203.0.113.5",
                    source_type="network",
                    metadata={"destination_port": port},
                )
                triggered = det.evaluate_event(db, ev)
                db.commit()
            assert len(triggered) == 1
            assert triggered[0].rule_id == "SOC-NET-001"
            assert triggered[0].evidence is not None
            assert triggered[0].evidence["distinct_count"] == 10

            # Pre-aggregated synthetic summary event format (distinct_ports: 24) also triggers.
            summary_ev = _add_event(
                db,
                event_id="EVT-SCAN-SUMMARY",
                event_type="port_scan",
                timestamp=base + timedelta(seconds=30),
                source_ip="192.0.2.99",
                source_type="network",
                metadata={"distinct_ports": 24, "protocol": "tcp"},
            )
            summary_alerts = det.evaluate_event(db, summary_ev)
            db.commit()
            assert len(summary_alerts) == 1
            assert summary_alerts[0].evidence["distinct_count"] == 24
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("event_type", "expected_rule", "expected_severity"),
    [
        ("suspicious_powershell", "SOC-EXEC-001", "high"),
        ("privilege_escalation", "SOC-PRIV-001", "critical"),
        ("file_integrity_change", "SOC-FIM-001", "medium"),
        ("unusual_outbound_connection", "SOC-NET-002", "medium"),
    ],
)
def test_single_event_rules_trigger_expected_alerts(
    tmp_path: Path,
    event_type: str,
    expected_rule: str,
    expected_severity: str,
) -> None:
    engine, sf = _make_session_factory(tmp_path)
    det = DetectionEngine(get_rule_registry())
    ts = datetime(2026, 12, 19, 17, 0, 0, tzinfo=timezone.utc)

    try:
        with sf() as db:
            ev = _add_event(
                db,
                event_id=f"EVT-SINGLE-{event_type}",
                event_type=event_type,
                timestamp=ts,
                raw_log="powershell -Command Write-Output harmless; rm -rf /",
            )
            alerts = det.evaluate_event(db, ev)
            db.commit()
            assert len(alerts) == 1
            assert alerts[0].rule_id == expected_rule
            assert alerts[0].severity == expected_severity
            assert "powershell -Command" not in str(alerts[0].evidence)
    finally:
        engine.dispose()


def test_disabled_rule_in_registry_never_generates_alerts(tmp_path: Path) -> None:
    engine, sf = _make_session_factory(tmp_path)
    disabled_rule = DetectionRule.model_validate(
        {
            "rule_id": "SOC-OFF-001",
            "name": "Disabled Alert Rule",
            "description": "Must never fire.",
            "severity": "critical",
            "enabled": False,
            "detection_type": "single_event",
            "event_types": ["privilege_escalation"],
            "alert_title": "Nope",
            "alert_description": "Nope",
        }
    )
    det = DetectionEngine(RuleRegistry([disabled_rule]))

    try:
        with sf() as db:
            ev = _add_event(
                db,
                event_id="EVT-OFF-1",
                event_type="privilege_escalation",
                timestamp=datetime(2026, 12, 19, 18, 0, 0, tzinfo=timezone.utc),
            )
            assert det.evaluate_event(db, ev) == []
            db.commit()
            assert db.execute(select(func.count(Alert.id))).scalar_one() == 0
    finally:
        engine.dispose()
