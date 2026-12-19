"""API and end-to-end integration tests for alerts, rules, and detection triggers."""

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from backend.app.core.security import APIKeyScope
from backend.app.models.api_key import APIKey


def _event(event_id: str, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "event_id": event_id,
        "timestamp": "2026-12-19T14:30:00Z",
        "source": "Windows Endpoint",
        "source_type": "endpoint",
        "hostname": "WIN-TEST-01",
        "source_ip": "192.0.2.25",
        "destination_ip": "10.10.1.20",
        "username": "alice",
        "event_type": "failed_login",
        "severity": "medium",
        "raw_log": "UNTRUSTED_RAW_LOG_PAYLOAD",
    }
    payload.update(overrides)
    return payload


def test_alert_and_rules_endpoints_enforce_scopes(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    _w_rec, write_key = issue_api_key(name="ingest", scopes=[APIKeyScope.EVENTS_WRITE])
    _r_rec, alert_read_key = issue_api_key(name="alert-reader", scopes=[APIKeyScope.ALERTS_READ])
    _m_rec, alert_manage_key = issue_api_key(name="alert-manager", scopes=[APIKeyScope.ALERTS_MANAGE])

    # Seed one alert via single event ingestion.
    assert isolated_client.post(
        "/api/v1/events",
        json=_event("EVT-SCOPE-PRIV", event_type="privilege_escalation", severity="critical"),
        headers={"X-API-Key": write_key},
    ).status_code == 201

    # Unauthenticated requests fail with 401.
    assert isolated_client.get("/api/v1/alerts").status_code == 401
    assert isolated_client.get("/api/v1/detection/rules").status_code == 401

    # Ingestion-only key cannot access alerts or rules.
    assert isolated_client.get("/api/v1/alerts", headers={"X-API-Key": write_key}).status_code == 403
    assert isolated_client.get("/api/v1/detection/rules", headers={"X-API-Key": write_key}).status_code == 403

    # alerts:read key can read alerts and rules, but cannot update alert status.
    list_resp = isolated_client.get("/api/v1/alerts", headers={"X-API-Key": alert_read_key})
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    alert_id = list_resp.json()["items"][0]["alert_id"]

    assert isolated_client.get(
        f"/api/v1/alerts/{alert_id}", headers={"X-API-Key": alert_read_key}
    ).status_code == 200
    assert isolated_client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "investigating"},
        headers={"X-API-Key": alert_read_key},
    ).status_code == 403

    rules_resp = isolated_client.get("/api/v1/detection/rules", headers={"X-API-Key": alert_read_key})
    assert rules_resp.status_code == 200
    assert rules_resp.json()["total"] == 8
    assert "rules.yaml" not in rules_resp.text
    assert "C:\\" not in rules_resp.text

    # alerts:manage key updates status successfully and records audit trail.
    patch_resp = isolated_client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "investigating"},
        headers={"X-API-Key": alert_manage_key},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"

    audit_resp = isolated_client.get(
        "/api/v1/audit-logs",
        params={"action": "alert.status_updated", "resource_type": "alert"},
        headers=admin_headers,
    )
    assert audit_resp.status_code == 200
    assert audit_resp.json()["total"] == 1
    assert audit_resp.json()["items"][0]["details"]["old_status"] == "new"
    assert audit_resp.json()["items"][0]["details"]["new_status"] == "investigating"


def test_single_event_ingestion_triggers_threshold_and_handles_duplicates(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    for idx in range(5):
        payload = _event(
            f"EVT-ING-BF-{idx}",
            timestamp=f"2026-12-19T14:3{idx}:00Z",
        )
        assert isolated_client.post(
            "/api/v1/events", json=payload, headers=admin_headers
        ).status_code == 201

    # Duplicate event returns 409 and must not create a second alert or bump count.
    dup = isolated_client.post(
        "/api/v1/events",
        json=_event("EVT-ING-BF-4", timestamp="2026-12-19T14:34:00Z"),
        headers=admin_headers,
    )
    assert dup.status_code == 409

    alerts = isolated_client.get("/api/v1/alerts", headers=admin_headers).json()
    assert alerts["total"] == 1
    alert = alerts["items"][0]
    assert alert["rule_id"] == "SOC-AUTH-001"
    assert alert["occurrence_count"] == 5
    assert "id" not in alert
    assert "fingerprint" not in alert

    detail = isolated_client.get(
        f"/api/v1/alerts/{alert['alert_id']}", headers=admin_headers
    ).json()
    assert len(detail["events"]) == 5
    assert "UNTRUSTED_RAW_LOG_PAYLOAD" not in str(detail)


def test_batch_ingestion_triggers_detection_and_filters_pagination(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    batch_events = [
        _event("EVT-B-PS", event_type="suspicious_powershell", hostname="WIN-PS-01"),
        _event("EVT-B-FIM", event_type="file_integrity_change", hostname="LIN-FIM-01"),
        _event("EVT-B-OUT", event_type="unusual_outbound_connection", hostname="FW-01"),
        _event("EVT-B-PS", event_type="suspicious_powershell", hostname="WIN-PS-01"),  # duplicate
    ]
    batch_resp = isolated_client.post(
        "/api/v1/events/batch", json={"events": batch_events}, headers=admin_headers
    )
    assert batch_resp.status_code == 200
    assert batch_resp.json()["created"] == 3
    assert batch_resp.json()["duplicates"] == 1

    page = isolated_client.get(
        "/api/v1/alerts", params={"limit": 2, "offset": 0}, headers=admin_headers
    ).json()
    assert page["total"] == 3
    assert page["has_more"] is True
    assert len(page["items"]) == 2

    by_rule = isolated_client.get(
        "/api/v1/alerts", params={"rule_id": "soc-fim-001"}, headers=admin_headers
    ).json()
    assert by_rule["total"] == 1
    assert by_rule["items"][0]["source_hostname"] == "LIN-FIM-01"

    by_sev = isolated_client.get(
        "/api/v1/alerts", params={"severity": "high"}, headers=admin_headers
    ).json()
    assert by_sev["total"] == 1
    assert by_sev["items"][0]["rule_id"] == "SOC-EXEC-001"

    by_host = isolated_client.get(
        "/api/v1/alerts", params={"source_hostname": "FW-01"}, headers=admin_headers
    ).json()
    assert by_host["total"] == 1

    alert_id = by_sev["items"][0]["alert_id"]
    assert isolated_client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "bad_status"},
        headers=admin_headers,
    ).status_code == 422
    assert isolated_client.get("/api/v1/alerts/ALT-MISSING", headers=admin_headers).status_code == 404
    assert isolated_client.patch(
        "/api/v1/alerts/ALT-MISSING/status",
        json={"status": "resolved"},
        headers=admin_headers,
    ).status_code == 404
    assert isolated_client.delete(
        f"/api/v1/alerts/{alert_id}", headers=admin_headers
    ).status_code == 405


def test_detection_failure_does_not_break_event_ingestion(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("Simulated detection engine failure")

    monkeypatch.setattr("backend.app.services.detection.run_detection_for_event_ids", _boom)

    resp = isolated_client.post(
        "/api/v1/events",
        json=_event("EVT-SAFE-INGEST", event_type="privilege_escalation"),
        headers=admin_headers,
    )
    assert resp.status_code == 201
    fetched = isolated_client.get("/api/v1/events/EVT-SAFE-INGEST", headers=admin_headers)
    assert fetched.status_code == 200
