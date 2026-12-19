"""Automated tests for SQLite database initialization and the SecurityEvent model."""

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import PROJECT_ROOT
from backend.app.db.session import create_db_engine, init_db, resolve_database_url
from backend.app.models.security_event import EventSeverity, EventStatus, SecurityEvent


def _make_temp_engine(tmp_path: Path):
    db_path = tmp_path / "test_soc.db"
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    return engine


def test_database_initializes_security_events_table_and_indexes(tmp_path: Path) -> None:
    engine = _make_temp_engine(tmp_path)
    try:
        # Calling init_db again must be safe and idempotent.
        init_db(engine)

        inspector = inspect(engine)
        assert "security_events" in inspector.get_table_names()

        column_names = {col["name"] for col in inspector.get_columns("security_events")}
        assert "metadata" in column_names
        assert "event_id" in column_names
        assert "timestamp" in column_names
        assert "received_at" in column_names

        indexes = inspector.get_indexes("security_events")
        indexed_columns = {
            col_name for index in indexes for col_name in index["column_names"] if col_name
        }
        for required_col in ("event_id", "timestamp", "severity", "event_type", "hostname"):
            assert required_col in indexed_columns

        event_id_unique = any(
            index["column_names"] == ["event_id"] and index["unique"] for index in indexes
        )
        assert event_id_unique
    finally:
        engine.dispose()


def test_relative_sqlite_url_resolves_against_project_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    resolved = resolve_database_url("sqlite:///./database/ai_soc_monitor.db")

    expected = (PROJECT_ROOT / "database" / "ai_soc_monitor.db").resolve()
    assert resolved.database == str(expected)


def test_save_and_retrieve_security_event(tmp_path: Path) -> None:
    engine = _make_temp_engine(tmp_path)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    occurred_at = datetime(2026, 12, 19, 14, 30, 0, tzinfo=timezone.utc)

    try:
        with session_factory() as session:
            event = SecurityEvent(
                event_id="EVT-DB-0001",
                timestamp=occurred_at,
                source="Windows Endpoint",
                source_type="endpoint",
                hostname="DESKTOP-001",
                source_ip="192.168.1.10",
                destination_ip="8.8.8.8",
                username="admin",
                event_type="failed_login",
                severity=EventSeverity.MEDIUM.value,
                description="Multiple failed login attempts detected.",
                raw_log="EventID=4625 Account=admin",
                event_metadata={"failed_attempts": 5, "auth": "password"},
            )
            session.add(event)
            session.commit()

        with session_factory() as session:
            stored = session.execute(
                select(SecurityEvent).where(SecurityEvent.event_id == "EVT-DB-0001")
            ).scalar_one()

            assert stored.id is not None
            assert stored.event_id == "EVT-DB-0001"
            assert stored.timestamp == occurred_at
            assert stored.timestamp.tzinfo == timezone.utc
            assert stored.received_at.tzinfo == timezone.utc
            assert stored.status == EventStatus.NEW.value
            assert stored.severity == EventSeverity.MEDIUM.value
            assert stored.event_metadata == {"failed_attempts": 5, "auth": "password"}
    finally:
        engine.dispose()


def test_duplicate_event_id_is_rejected(tmp_path: Path) -> None:
    engine = _make_temp_engine(tmp_path)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    ts = datetime(2026, 12, 19, 14, 30, 0, tzinfo=timezone.utc)

    try:
        with session_factory() as session:
            session.add(
                SecurityEvent(
                    event_id="EVT-DUP-0001",
                    timestamp=ts,
                    source="Linux Server",
                    source_type="server",
                    event_type="ssh_login_failed",
                    severity=EventSeverity.HIGH.value,
                )
            )
            session.commit()

        with session_factory() as session:
            session.add(
                SecurityEvent(
                    event_id="EVT-DUP-0001",
                    timestamp=ts,
                    source="Linux Server",
                    source_type="server",
                    event_type="ssh_login_failed",
                    severity=EventSeverity.HIGH.value,
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()
    finally:
        engine.dispose()


def test_optional_fields_work_when_omitted(tmp_path: Path) -> None:
    engine = _make_temp_engine(tmp_path)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    try:
        with session_factory() as session:
            session.add(
                SecurityEvent(
                    event_id="EVT-MIN-0001",
                    timestamp=datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc),
                    source="Firewall",
                    source_type="network",
                    event_type="port_scan",
                    severity=EventSeverity.LOW.value,
                )
            )
            session.commit()

        with session_factory() as session:
            stored = session.execute(
                select(SecurityEvent).where(SecurityEvent.event_id == "EVT-MIN-0001")
            ).scalar_one()

            assert stored.hostname is None
            assert stored.source_ip is None
            assert stored.destination_ip is None
            assert stored.username is None
            assert stored.description is None
            assert stored.raw_log is None
            assert stored.event_metadata is None
            assert stored.status == EventStatus.NEW.value
    finally:
        engine.dispose()


def test_check_constraints_reject_invalid_severity_and_status(tmp_path: Path) -> None:
    engine = _make_temp_engine(tmp_path)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    ts = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)

    try:
        with session_factory() as session:
            session.add(
                SecurityEvent(
                    event_id="EVT-BAD-SEV",
                    timestamp=ts,
                    source="Firewall",
                    source_type="network",
                    event_type="alert",
                    severity="extreme",
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()

        with session_factory() as session:
            session.add(
                SecurityEvent(
                    event_id="EVT-BAD-STATUS",
                    timestamp=ts,
                    source="Firewall",
                    source_type="network",
                    event_type="alert",
                    severity=EventSeverity.LOW.value,
                    status="deleted",
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()
    finally:
        engine.dispose()
