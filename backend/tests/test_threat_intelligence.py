"""Tests for threat intelligence providers, indicator validation, caching, and alert enrichment."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.app.core.security import APIKeyScope
from backend.app.db.session import create_db_engine, init_db
from backend.app.db.types import utc_now
from backend.app.models.alert import Alert
from backend.app.models.api_key import APIKey
from backend.app.models.indicator_enrichment import IndicatorEnrichment
from backend.app.models.security_event import SecurityEvent
from backend.app.services.enrichment import enrich_alert, extract_indicators_for_alert
from backend.app.threat_intelligence.base import (
    DisabledExternalProvider,
    ExternalProviderConfig,
    ProviderRateLimitError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    ThreatIntelProvider,
)
from backend.app.threat_intelligence.manager import (
    ThreatIntelManager,
    reset_threat_intel_manager,
)
from backend.app.threat_intelligence.mock_provider import MockThreatIntelProvider
from backend.app.threat_intelligence.schemas import (
    IndicatorType,
    NormalizedEnrichment,
    Verdict,
    normalize_and_validate_indicator,
)


def _make_sf(tmp_path: Path):
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'ti_test.db').as_posix()}")
    init_db(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class _CountingMockProvider(ThreatIntelProvider):
    name = "counting_mock"
    is_mock = True

    def __init__(self, ttl_seconds: int = 3600) -> None:
        self.calls = 0
        self._inner = MockThreatIntelProvider(ttl_seconds=ttl_seconds)

    def lookup(self, indicator: str, indicator_type: IndicatorType) -> NormalizedEnrichment:
        self.calls += 1
        result = self._inner.lookup(indicator, indicator_type)
        return result.model_copy(update={"provider": self.name})


class _FailingProvider(ThreatIntelProvider):
    name = "failing_provider"
    is_mock = False

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def lookup(self, indicator: str, indicator_type: IndicatorType) -> NormalizedEnrichment:
        del indicator, indicator_type
        raise self._exc


def test_mock_provider_covers_ip_domain_hashes_and_labels_simulated() -> None:
    provider = MockThreatIntelProvider()

    mal_ip = provider.lookup("192.0.2.10", IndicatorType.IP)
    assert mal_ip.verdict == Verdict.MALICIOUS
    assert mal_ip.reputation_score >= 70
    assert mal_ip.is_mock is True
    assert "simulated" in mal_ip.tags
    assert mal_ip.simulated_notice is not None

    priv_ip = provider.lookup("10.10.1.5", IndicatorType.IP)
    assert priv_ip.verdict == Verdict.CLEAN
    assert priv_ip.reputation_score == 0

    unk_ip = provider.lookup("198.51.100.250", IndicatorType.IP)
    assert unk_ip.verdict == Verdict.UNKNOWN
    assert unk_ip.reputation_score == 0

    susp_dom = provider.lookup("suspicious-sim.example", IndicatorType.DOMAIN)
    assert susp_dom.verdict == Verdict.SUSPICIOUS
    assert 30 <= susp_dom.reputation_score <= 69

    clean_dom = provider.lookup("clean-sim.example", IndicatorType.DOMAIN)
    assert clean_dom.verdict == Verdict.CLEAN

    assert provider.lookup("d" * 32, IndicatorType.MD5).verdict == Verdict.MALICIOUS
    assert provider.lookup("b" * 40, IndicatorType.SHA1).verdict == Verdict.SUSPICIOUS
    assert provider.lookup("0" * 64, IndicatorType.SHA256).verdict == Verdict.CLEAN


@pytest.mark.parametrize(
    ("raw", "ind_type", "expected"),
    [
        ("2001:0db8::0055", IndicatorType.IP, "2001:db8::55"),
        ("  192.0.2.10 ", IndicatorType.IP, "192.0.2.10"),
        ("Malicious-Sim.Example.", IndicatorType.DOMAIN, "malicious-sim.example"),
        ("F" * 64, IndicatorType.SHA256, "f" * 64),
        ("A" * 32, IndicatorType.MD5, "a" * 32),
        ("B" * 40, IndicatorType.SHA1, "b" * 40),
    ],
)
def test_valid_indicator_normalization(raw: str, ind_type: IndicatorType, expected: str) -> None:
    assert normalize_and_validate_indicator(raw, ind_type) == expected


@pytest.mark.parametrize(
    ("raw", "ind_type"),
    [
        ("999.999.1.1", IndicatorType.IP),
        ("http://192.0.2.10/path", IndicatorType.IP),
        ("http://malicious-sim.example/phish", IndicatorType.DOMAIN),
        ("file:///etc/passwd", IndicatorType.DOMAIN),
        ("192.0.2.10", IndicatorType.DOMAIN),
        ("localhost", IndicatorType.DOMAIN),
        ("bad domain.example", IndicatorType.DOMAIN),
        ("evil.example:443", IndicatorType.DOMAIN),
        ("abc123", IndicatorType.MD5),
        ("z" * 32, IndicatorType.MD5),
        ("a" * 32, IndicatorType.SHA256),
        ("192.0.2.10\x00", IndicatorType.IP),
    ],
)
def test_invalid_indicators_are_rejected(raw: str, ind_type: IndicatorType) -> None:
    with pytest.raises(ValueError):
        normalize_and_validate_indicator(raw, ind_type)


def test_sqlite_cache_hit_miss_expiry_refresh_and_constraints(tmp_path: Path) -> None:
    engine, sf = _make_sf(tmp_path)
    provider = _CountingMockProvider(ttl_seconds=3600)
    manager = ThreatIntelManager(provider, cache_ttl_seconds=3600)

    try:
        with sf() as db:
            # 1. Cache miss queries provider.
            first, row_id = manager.lookup(db, "192.0.2.10", IndicatorType.IP)
            assert first.cached is False
            assert provider.calls == 1

            # 2. Fresh cache hit avoids provider call.
            second, row_id_2 = manager.lookup(db, "192.0.2.10", IndicatorType.IP)
            assert second.cached is True
            assert row_id_2 == row_id
            assert provider.calls == 1

            # 3. Expire cache record -> next lookup refreshes in place without duplicating.
            row = db.execute(
                select(IndicatorEnrichment).where(IndicatorEnrichment.id == row_id)
            ).scalar_one()
            row.expires_at = utc_now() - timedelta(minutes=5)
            db.commit()

            third, row_id_3 = manager.lookup(db, "192.0.2.10", IndicatorType.IP)
            assert third.cached is False
            assert row_id_3 == row_id
            assert provider.calls == 2
            assert db.execute(select(func.count(IndicatorEnrichment.id))).scalar_one() == 1

            # 4. Duplicate (indicator, indicator_type, provider) prevented by DB constraint.
            db.add(
                IndicatorEnrichment(
                    indicator="192.0.2.10",
                    indicator_type="ip",
                    reputation_score=50,
                    verdict="suspicious",
                    categories=[],
                    tags=[],
                    provider=provider.name,
                    is_mock=True,
                    last_checked=utc_now(),
                    expires_at=utc_now() + timedelta(hours=1),
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # 5. Out-of-range score prevented by CHECK constraint.
            db.add(
                IndicatorEnrichment(
                    indicator="198.51.100.1",
                    indicator_type="ip",
                    reputation_score=150,
                    verdict="malicious",
                    categories=[],
                    tags=[],
                    provider=provider.name,
                    is_mock=True,
                    last_checked=utc_now(),
                    expires_at=utc_now() + timedelta(hours=1),
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # 6. force_refresh bypasses fresh cache.
            refreshed, _ = manager.lookup(db, "192.0.2.10", IndicatorType.IP, force_refresh=True)
            assert refreshed.cached is False
            assert provider.calls == 3
    finally:
        engine.dispose()


def test_external_provider_stub_is_disabled_and_hides_secrets() -> None:
    secret = "SUPER_SECRET_PROVIDER_KEY"
    cfg = ExternalProviderConfig(enabled=False, api_key=secret)
    assert secret not in repr(cfg)

    stub = DisabledExternalProvider(name="virustotal", config=cfg)
    with pytest.raises(ProviderUnavailableError) as exc_info:
        stub.lookup("192.0.2.10", IndicatorType.IP)
    assert secret not in str(exc_info.value)


def test_extract_indicators_ignores_raw_log_usernames_and_secrets() -> None:
    ts = datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc)
    alert = Alert(
        alert_id="ALT-EXT-1",
        rule_id="SOC-NET-002",
        title="Outbound",
        description="desc-secret.example",
        severity="medium",
        first_seen=ts,
        last_seen=ts,
        source_ip="192.0.2.10",
        destination_ip="10.10.1.5",
        fingerprint="fp-ext-1",
    )
    event = SecurityEvent(
        event_id="EVT-EXT-1",
        timestamp=ts,
        source="Sensor",
        source_type="network",
        hostname="host-should-not-leak.example",
        username="user.secret.example",
        source_ip="192.0.2.10",  # duplicate of alert.source_ip
        destination_ip="10.10.1.5",
        event_type="unusual_outbound_connection",
        severity="medium",
        description="http://desc-evil.example",
        raw_log="GET http://raw-log-evil.example src=203.0.113.200 token=abc123",
        event_metadata={
            "domain": "malicious-sim.example",
            "domains": ["suspicious-sim.example", "not valid domain", "malicious-sim.example"],
            "sha256": "F" * 64,
            "file_hash": "d" * 32,
            "remote_ip": "198.51.100.42",
            "password": "password-leak.example",
        },
    )

    extracted = extract_indicators_for_alert(alert, [event])
    assert extracted == [
        ("192.0.2.10", IndicatorType.IP),
        ("10.10.1.5", IndicatorType.IP),
        ("198.51.100.42", IndicatorType.IP),
        ("malicious-sim.example", IndicatorType.DOMAIN),
        ("suspicious-sim.example", IndicatorType.DOMAIN),
        ("f" * 64, IndicatorType.SHA256),
        ("d" * 32, IndicatorType.MD5),
    ]
    extracted_values = {item[0] for item in extracted}
    assert "raw-log-evil.example" not in extracted_values
    assert "203.0.113.200" not in extracted_values
    assert "desc-secret.example" not in extracted_values
    assert "password-leak.example" not in extracted_values
    assert "user.secret.example" not in extracted_values
    assert "host-should-not-leak.example" not in extracted_values


def test_threat_intel_and_alert_enrichment_api_auth_and_cache(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    reset_threat_intel_manager()
    _w_rec, write_key = issue_api_key(name="ti-write", scopes=[APIKeyScope.EVENTS_WRITE])
    _r_rec, read_key = issue_api_key(name="ti-read", scopes=[APIKeyScope.ALERTS_READ])
    _m_rec, manage_key = issue_api_key(name="ti-manage", scopes=[APIKeyScope.ALERTS_MANAGE])

    # Unauthenticated and ingestion-only keys are rejected.
    assert isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "192.0.2.10", "indicator_type": "ip"},
    ).status_code == 401
    assert isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "192.0.2.10", "indicator_type": "ip"},
        headers={"X-API-Key": write_key},
    ).status_code == 403

    # Lookup endpoint works, rejects URL/SSRF inputs, and caches on repeat calls.
    bad_lookup = isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "http://169.254.169.254/latest/meta-data", "indicator_type": "ip"},
        headers={"X-API-Key": read_key},
    )
    assert bad_lookup.status_code == 422

    first_lookup = isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "malicious-sim.example", "indicator_type": "domain"},
        headers={"X-API-Key": read_key},
    )
    assert first_lookup.status_code == 200
    assert first_lookup.json()["verdict"] == "malicious"
    assert first_lookup.json()["is_mock"] is True
    assert first_lookup.json()["cached"] is False

    second_lookup = isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "MALICIOUS-SIM.EXAMPLE.", "indicator_type": "domain"},
        headers={"X-API-Key": read_key},
    )
    assert second_lookup.status_code == 200
    assert second_lookup.json()["cached"] is True

    # Ingest event that triggers SOC-NET-002 alert containing IP, domain, hash, and secret raw_log.
    assert isolated_client.post(
        "/api/v1/events",
        json={
            "event_id": "EVT-TI-ALERT-1",
            "timestamp": "2026-12-19T14:30:00Z",
            "source": "Firewall",
            "source_type": "network",
            "hostname": "FW-TI-01",
            "source_ip": "192.0.2.10",
            "destination_ip": "10.10.1.5",
            "event_type": "unusual_outbound_connection",
            "severity": "medium",
            "raw_log": "DO_NOT_LEAK raw-secret-domain.example",
            "metadata": {
                "domain": "malicious-sim.example",
                "sha256": "f" * 64,
            },
        },
        headers={"X-API-Key": write_key},
    ).status_code == 201

    alerts_resp = isolated_client.get("/api/v1/alerts", headers={"X-API-Key": read_key})
    alert_id = alerts_resp.json()["items"][0]["alert_id"]

    # Enrich requires alerts:manage.
    assert isolated_client.post(
        f"/api/v1/alerts/{alert_id}/enrich", headers={"X-API-Key": read_key}
    ).status_code == 403
    assert isolated_client.get(
        f"/api/v1/alerts/{alert_id}/enrichment", headers={"X-API-Key": write_key}
    ).status_code == 403
    assert isolated_client.get(
        "/api/v1/alerts/ALT-MISSING/enrichment", headers={"X-API-Key": read_key}
    ).status_code == 404
    assert isolated_client.post(
        "/api/v1/alerts/ALT-MISSING/enrich", headers={"X-API-Key": manage_key}
    ).status_code == 404

    enrich_resp = isolated_client.post(
        f"/api/v1/alerts/{alert_id}/enrich", headers={"X-API-Key": manage_key}
    )
    assert enrich_resp.status_code == 200
    body = enrich_resp.json()
    assert body["total_indicators"] == 4
    assert body["failed_count"] == 0
    assert body["cached_count"] == 1  # malicious-sim.example served from earlier lookup cache
    assert body["enriched_count"] == 3
    assert "raw-secret-domain.example" not in enrich_resp.text
    assert "DO_NOT_LEAK" not in enrich_resp.text

    # Persisted enrichments appear in GET /enrichment and GET /api/v1/alerts/{alert_id}.
    get_enr = isolated_client.get(
        f"/api/v1/alerts/{alert_id}/enrichment", headers={"X-API-Key": read_key}
    )
    assert get_enr.status_code == 200
    assert get_enr.json()["total_indicators"] == 4

    detail = isolated_client.get(
        f"/api/v1/alerts/{alert_id}", headers={"X-API-Key": read_key}
    )
    assert detail.status_code == 200
    assert len(detail.json()["enrichments"]) == 4

    audit = isolated_client.get(
        "/api/v1/audit-logs", params={"action": "alert.enriched"}, headers=admin_headers
    )
    assert audit.json()["total"] == 1


@pytest.mark.parametrize(
    "exc",
    [
        ProviderUnavailableError("Provider offline."),
        ProviderRateLimitError("Rate limit exceeded."),
        ProviderTimeoutError("Provider request timed out."),
    ],
)
def test_provider_failure_isolation_on_lookup_and_alert_retrieval(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
) -> None:
    failing_manager = ThreatIntelManager(_FailingProvider(exc))
    monkeypatch.setattr(
        "backend.app.api.threat_intel.get_threat_intel_manager",
        lambda: failing_manager,
    )

    lookup_resp = isolated_client.get(
        "/api/v1/threat-intelligence/lookup",
        params={"indicator": "192.0.2.10", "indicator_type": "ip"},
        headers=admin_headers,
    )
    assert lookup_resp.status_code == 503

    assert isolated_client.post(
        "/api/v1/events",
        json={
            "event_id": f"EVT-FAIL-{type(exc).__name__}",
            "timestamp": "2026-12-19T14:30:00Z",
            "source": "Firewall",
            "source_type": "network",
            "source_ip": "192.0.2.10",
            "event_type": "unusual_outbound_connection",
            "severity": "medium",
        },
        headers=admin_headers,
    ).status_code == 201

    alert_id = isolated_client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]["alert_id"]

    # Enrich records failure gracefully without raising 500.
    monkeypatch.setattr(
        "backend.app.services.enrichment.get_threat_intel_manager",
        lambda: failing_manager,
    )
    enrich_resp = isolated_client.post(f"/api/v1/alerts/{alert_id}/enrich", headers=admin_headers)
    assert enrich_resp.status_code == 200
    assert enrich_resp.json()["failed_count"] == 1
    assert enrich_resp.json()["enriched_count"] == 0

    # Alert detail retrieval still succeeds even if cached enrichment read throws.
    def _broken_records(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("cache read failure")

    monkeypatch.setattr("backend.app.services.enrichment.get_alert_enrichment_records", _broken_records)
    detail_resp = isolated_client.get(f"/api/v1/alerts/{alert_id}", headers=admin_headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["enrichments"] == []
