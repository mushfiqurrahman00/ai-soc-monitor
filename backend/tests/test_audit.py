"""Tests for append-only audit logging and administrator retrieval."""

from collections.abc import Callable
from datetime import timedelta

from fastapi.testclient import TestClient

from backend.app.core.security import APIKeyScope
from backend.app.db.types import utc_now
from backend.app.models.api_key import APIKey


def test_key_lifecycle_and_failed_auth_are_audited_without_secrets(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    # Trigger a failed auth attempt with a fake secret string.
    fake_secret = "aisoc.key_deadbeefdeadbeef.SUPER_SECRET_SHOULD_NOT_APPEAR"
    assert isolated_client.get(
        "/api/v1/events", headers={"X-API-Key": fake_secret}
    ).status_code == 401

    created = isolated_client.post(
        "/api/v1/auth/api-keys",
        json={"name": "audit-temp-key", "scopes": ["events:read"]},
        headers=admin_headers,
    )
    assert created.status_code == 201
    temp_key_id = created.json()["key_id"]
    temp_plaintext = created.json()["api_key"]

    revoked = isolated_client.delete(
        f"/api/v1/auth/api-keys/{temp_key_id}", headers=admin_headers
    )
    assert revoked.status_code == 200

    logs_resp = isolated_client.get(
        "/api/v1/audit-logs", params={"limit": 100}, headers=admin_headers
    )
    assert logs_resp.status_code == 200
    body = logs_resp.json()
    actions = {item["action"] for item in body["items"]}
    assert "auth.failed" in actions
    assert "api_key.created" in actions
    assert "api_key.revoked" in actions

    serialized = logs_resp.text
    assert fake_secret not in serialized
    assert temp_plaintext not in serialized
    assert "SUPER_SECRET_SHOULD_NOT_APPEAR" not in serialized


def test_event_create_status_update_and_batch_are_audited(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    raw_secret_log = "Sensitive raw payload should stay out of audit_logs"
    event_resp = isolated_client.post(
        "/api/v1/events",
        json={
            "event_id": "EVT-AUD-1",
            "timestamp": "2026-12-19T14:30:00Z",
            "source": "Linux Server",
            "source_type": "server",
            "event_type": "ssh_auth_failure",
            "severity": "high",
            "raw_log": raw_secret_log,
        },
        headers=admin_headers,
    )
    assert event_resp.status_code == 201

    patch_resp = isolated_client.patch(
        "/api/v1/events/EVT-AUD-1/status",
        json={"status": "resolved"},
        headers=admin_headers,
    )
    assert patch_resp.status_code == 200

    batch_resp = isolated_client.post(
        "/api/v1/events/batch",
        json={
            "events": [
                {
                    "event_id": "EVT-AUD-B1",
                    "timestamp": "2026-12-19T14:31:00Z",
                    "source": "Firewall",
                    "source_type": "network",
                    "event_type": "port_scan",
                    "severity": "medium",
                }
            ]
        },
        headers=admin_headers,
    )
    assert batch_resp.status_code == 200

    created_logs = isolated_client.get(
        "/api/v1/audit-logs",
        params={"action": "event.created", "resource_type": "security_event"},
        headers=admin_headers,
    )
    assert created_logs.json()["total"] == 1
    assert created_logs.json()["items"][0]["resource_id"] == "EVT-AUD-1"
    assert raw_secret_log not in created_logs.text

    status_logs = isolated_client.get(
        "/api/v1/audit-logs",
        params={"action": "event.status_updated"},
        headers=admin_headers,
    )
    assert status_logs.json()["total"] == 1
    assert status_logs.json()["items"][0]["details"] == {
        "old_status": "new",
        "new_status": "resolved",
    }

    batch_logs = isolated_client.get(
        "/api/v1/audit-logs",
        params={"action": "event.batch_ingested"},
        headers=admin_headers,
    )
    assert batch_logs.json()["total"] == 1
    assert batch_logs.json()["items"][0]["details"]["created"] == 1


def test_audit_retrieval_requires_admin_and_is_append_only(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    _r_rec, read_key = issue_api_key(name="read-only", scopes=[APIKeyScope.EVENTS_READ])

    assert isolated_client.get("/api/v1/audit-logs").status_code == 401
    assert isolated_client.get("/api/v1/audit-logs", headers={"X-API-Key": read_key}).status_code == 403

    # Audit logs must not expose write/modify/delete HTTP methods.
    assert isolated_client.post("/api/v1/audit-logs", json={}, headers=admin_headers).status_code == 405
    assert isolated_client.put("/api/v1/audit-logs", json={}, headers=admin_headers).status_code == 405
    assert isolated_client.patch("/api/v1/audit-logs", json={}, headers=admin_headers).status_code == 405
    assert isolated_client.delete("/api/v1/audit-logs", headers=admin_headers).status_code == 405


def test_audit_date_range_and_pagination(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    now = utc_now()
    future = now + timedelta(hours=1)
    past = now - timedelta(hours=1)

    valid_range = isolated_client.get(
        "/api/v1/audit-logs",
        params={
            "from_time": past.isoformat(),
            "to_time": future.isoformat(),
            "limit": 1,
            "offset": 0,
        },
        headers=admin_headers,
    )
    assert valid_range.status_code == 200
    assert valid_range.json()["limit"] == 1
    assert len(valid_range.json()["items"]) == 1

    bad_range = isolated_client.get(
        "/api/v1/audit-logs",
        params={"from_time": future.isoformat(), "to_time": past.isoformat()},
        headers=admin_headers,
    )
    assert bad_range.status_code == 422
