"""Tests for POST /api/v1/events/batch and request size limits."""

from collections.abc import Callable

from fastapi.testclient import TestClient

from backend.app.core.security import APIKeyScope
from backend.app.models.api_key import APIKey


def _event(event_id: str, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "event_id": event_id,
        "timestamp": "2026-12-19T14:30:00Z",
        "source": "Batch Test Source",
        "source_type": "endpoint",
        "event_type": "failed_login",
        "severity": "medium",
    }
    payload.update(overrides)
    return payload


def test_batch_requires_events_write_scope(
    isolated_client: TestClient,
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    _r_rec, read_key = issue_api_key(name="read-only", scopes=[APIKeyScope.EVENTS_READ])
    assert isolated_client.post("/api/v1/events/batch", json={"events": []}).status_code == 401
    assert isolated_client.post(
        "/api/v1/events/batch", json={"events": []}, headers={"X-API-Key": read_key}
    ).status_code == 403


def test_valid_batch_and_empty_batch(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    empty_resp = isolated_client.post(
        "/api/v1/events/batch", json={"events": []}, headers=admin_headers
    )
    assert empty_resp.status_code == 200
    assert empty_resp.json() == {
        "total_submitted": 0,
        "created": 0,
        "duplicates": 0,
        "invalid": 0,
        "results": [],
    }

    batch = [_event(f"EVT-BATCH-{i}") for i in range(3)]
    resp = isolated_client.post(
        "/api/v1/events/batch", json={"events": batch}, headers=admin_headers
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_submitted"] == 3
    assert body["created"] == 3
    assert body["duplicates"] == 0
    assert body["invalid"] == 0
    assert [item["outcome"] for item in body["results"]] == ["created", "created", "created"]

    stored = isolated_client.get("/api/v1/events", headers=admin_headers)
    assert stored.json()["total"] == 3


def test_partial_success_handles_duplicates_and_invalid_items(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    # Seed one pre-existing event in the database.
    assert isolated_client.post(
        "/api/v1/events", json=_event("EVT-EXISTING"), headers=admin_headers
    ).status_code == 201

    batch = [
        _event("EVT-NEW-1"),
        _event("EVT-EXISTING"),  # duplicate of existing DB record
        _event("EVT-NEW-1"),  # duplicate inside the same batch
        _event("EVT-BAD-SEV", severity="ultra"),  # invalid enum
        "not-a-json-object",  # non-dict item
        _event("EVT-NEW-2", source_ip="invalid-ip"),  # invalid IP
        _event("EVT-NEW-3"),  # valid item after failures must still commit
    ]

    resp = isolated_client.post(
        "/api/v1/events/batch", json={"events": batch}, headers=admin_headers
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_submitted"] == 7
    assert body["created"] == 2
    assert body["duplicates"] == 2
    assert body["invalid"] == 3
    assert [r["outcome"] for r in body["results"]] == [
        "created",
        "duplicate",
        "duplicate",
        "invalid",
        "invalid",
        "invalid",
        "created",
    ]

    # Confirm valid events persisted and invalid/duplicate events did not corrupt DB.
    stored = isolated_client.get("/api/v1/events", headers=admin_headers)
    stored_ids = {item["event_id"] for item in stored.json()["items"]}
    assert stored_ids == {"EVT-EXISTING", "EVT-NEW-1", "EVT-NEW-3"}


def test_batch_larger_than_100_is_rejected(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    oversized = [_event(f"EVT-OVER-{i}") for i in range(101)]
    resp = isolated_client.post(
        "/api/v1/events/batch", json={"events": oversized}, headers=admin_headers
    )
    assert resp.status_code == 422


def test_oversized_request_body_returns_413(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    huge_payload = '{"events":[],"padding":"' + ("a" * (11 * 1024 * 1024)) + '"}'
    resp = isolated_client.post(
        "/api/v1/events/batch",
        content=huge_payload,
        headers={**admin_headers, "Content-Type": "application/json"},
    )
    assert resp.status_code == 413
