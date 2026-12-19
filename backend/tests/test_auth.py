"""Tests for API key authentication, scopes, revocation, and admin bootstrap."""

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.core.config import get_settings
from backend.app.core.security import APIKeyScope
from backend.app.db.session import dispose_engine, get_session_factory
from backend.app.db.types import utc_now
from backend.app.models.api_key import APIKey
from scripts.bootstrap_admin_key import bootstrap_admin_key


def _sample_event(event_id: str = "EVT-AUTH-1") -> dict[str, object]:
    return {
        "event_id": event_id,
        "timestamp": "2026-12-19T14:30:00Z",
        "source": "Windows Endpoint",
        "source_type": "endpoint",
        "event_type": "failed_login",
        "severity": "medium",
    }


def test_missing_and_invalid_api_keys_return_uniform_401(
    isolated_client: TestClient,
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    record, valid_key = issue_api_key(name="real-key", scopes=[APIKeyScope.EVENTS_READ])
    bad_secret_key = f"aisoc.{record.key_id}.{'x' * 43}"
    unknown_id_key = f"aisoc.key_{'0' * 16}.{'y' * 43}"

    responses = [
        isolated_client.get("/api/v1/events"),
        isolated_client.get("/api/v1/events", headers={"X-API-Key": "not-a-valid-key"}),
        isolated_client.get("/api/v1/events", headers={"X-API-Key": unknown_id_key}),
        isolated_client.get("/api/v1/events", headers={"X-API-Key": bad_secret_key}),
    ]
    for resp in responses:
        assert resp.status_code == 401
        assert resp.json() == {"detail": "Authentication required. Invalid or missing API key."}

    # Confirm valid key works cleanly.
    ok_resp = isolated_client.get("/api/v1/events", headers={"X-API-Key": valid_key})
    assert ok_resp.status_code == 200


def test_revoked_expired_and_inactive_keys_are_rejected(
    isolated_client: TestClient,
    issue_api_key: Callable[..., tuple[APIKey, str]],
    admin_headers: dict[str, str],
) -> None:
    revoked_rec, revoked_key = issue_api_key(name="to-revoke", scopes=[APIKeyScope.EVENTS_READ])
    revoke_resp = isolated_client.delete(
        f"/api/v1/auth/api-keys/{revoked_rec.key_id}", headers=admin_headers
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["is_active"] is False
    assert revoke_resp.json()["revoked_at"] is not None

    _exp_rec, expired_key = issue_api_key(
        name="expired-key",
        scopes=[APIKeyScope.EVENTS_READ],
        expires_at=utc_now() - timedelta(minutes=5),
    )
    _inact_rec, inactive_key = issue_api_key(
        name="inactive-key",
        scopes=[APIKeyScope.EVENTS_READ],
        is_active=False,
    )

    for bad_key in (revoked_key, expired_key, inactive_key):
        resp = isolated_client.get("/api/v1/events", headers={"X-API-Key": bad_key})
        assert resp.status_code == 401
        assert resp.json() == {"detail": "Authentication required. Invalid or missing API key."}


def test_scopes_enforce_least_privilege(
    isolated_client: TestClient,
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    _w_rec, write_key = issue_api_key(name="writer", scopes=[APIKeyScope.EVENTS_WRITE])
    _r_rec, read_key = issue_api_key(name="reader", scopes=[APIKeyScope.EVENTS_READ])
    _s_rec, status_key = issue_api_key(name="triage", scopes=[APIKeyScope.EVENTS_STATUS_WRITE])

    write_headers = {"X-API-Key": write_key}
    read_headers = {"X-API-Key": read_key}
    status_headers = {"X-API-Key": status_key}

    # Ingestion-only key can create events, but cannot read, update status, manage keys, or read audit logs.
    assert isolated_client.post("/api/v1/events", json=_sample_event(), headers=write_headers).status_code == 201
    assert isolated_client.get("/api/v1/events", headers=write_headers).status_code == 403
    assert isolated_client.patch(
        "/api/v1/events/EVT-AUTH-1/status", json={"status": "investigating"}, headers=write_headers
    ).status_code == 403
    assert isolated_client.get("/api/v1/auth/api-keys", headers=write_headers).status_code == 403
    assert isolated_client.get("/api/v1/audit-logs", headers=write_headers).status_code == 403

    # Read-only key can read, but cannot write or change status.
    assert isolated_client.get("/api/v1/events", headers=read_headers).status_code == 200
    assert isolated_client.get("/api/v1/events/EVT-AUTH-1", headers=read_headers).status_code == 200
    assert isolated_client.post(
        "/api/v1/events", json=_sample_event("EVT-AUTH-2"), headers=read_headers
    ).status_code == 403
    assert isolated_client.patch(
        "/api/v1/events/EVT-AUTH-1/status", json={"status": "investigating"}, headers=read_headers
    ).status_code == 403

    # Status-write key can update event status.
    patch_resp = isolated_client.patch(
        "/api/v1/events/EVT-AUTH-1/status", json={"status": "investigating"}, headers=status_headers
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"


def test_plaintext_key_never_stored_and_hashes_never_exposed(
    isolated_client: TestClient,
    admin_headers: dict[str, str],
) -> None:
    create_resp = isolated_client.post(
        "/api/v1/auth/api-keys",
        json={
            "name": "collector-01",
            "description": "Windows endpoint collector",
            "scopes": ["events:write"],
        },
        headers=admin_headers,
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    plaintext = created["api_key"]
    key_id = created["key_id"]
    assert "key_hash" not in created
    assert "id" not in created

    with get_session_factory()() as db:
        db_row = db.execute(select(APIKey).where(APIKey.key_id == key_id)).scalar_one()
        assert db_row.key_hash != plaintext
        assert plaintext not in db_row.key_hash
        assert db_row.key_hash.startswith("sha256$")

    list_resp = isolated_client.get("/api/v1/auth/api-keys", headers=admin_headers)
    assert list_resp.status_code == 200
    for item in list_resp.json()["items"]:
        assert "key_hash" not in item
        assert "api_key" not in item

    single_resp = isolated_client.get(f"/api/v1/auth/api-keys/{key_id}", headers=admin_headers)
    assert single_resp.status_code == 200
    assert "key_hash" not in single_resp.json()
    assert "api_key" not in single_resp.json()


def test_admin_revocation_prevents_self_lockout_and_double_revoke(
    isolated_client: TestClient,
    issue_api_key: Callable[..., tuple[APIKey, str]],
) -> None:
    admin_1, admin_1_key = issue_api_key(name="admin-1", scopes=[APIKeyScope.ADMIN])
    admin_2, admin_2_key = issue_api_key(name="admin-2", scopes=[APIKeyScope.ADMIN])

    # Self-revocation is blocked.
    self_resp = isolated_client.delete(
        f"/api/v1/auth/api-keys/{admin_1.key_id}", headers={"X-API-Key": admin_1_key}
    )
    assert self_resp.status_code == 409

    # Revoking second admin while first admin remains active succeeds.
    revoke_other = isolated_client.delete(
        f"/api/v1/auth/api-keys/{admin_2.key_id}", headers={"X-API-Key": admin_1_key}
    )
    assert revoke_other.status_code == 200

    # Double revocation is rejected cleanly.
    double_revoke = isolated_client.delete(
        f"/api/v1/auth/api-keys/{admin_2.key_id}", headers={"X-API-Key": admin_1_key}
    )
    assert double_revoke.status_code == 409

    # Soft revoke keeps row in DB rather than deleting it.
    with get_session_factory()() as db:
        row = db.execute(select(APIKey).where(APIKey.key_id == admin_2.key_id)).scalar_one()
        assert row.revoked_at is not None
        assert row.is_active is False

    # Revoked admin-2 can no longer authenticate.
    assert isolated_client.get(
        "/api/v1/auth/api-keys", headers={"X-API-Key": admin_2_key}
    ).status_code == 401


def test_bootstrap_admin_key_cli_enforces_secret_and_single_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "bootstrap.db"
    monkeypatch.setenv("SOC_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.delenv("SOC_BOOTSTRAP_ADMIN_SECRET", raising=False)
    get_settings.cache_clear()
    dispose_engine()

    try:
        with pytest.raises(ValueError, match="SOC_BOOTSTRAP_ADMIN_SECRET"):
            bootstrap_admin_key()

        monkeypatch.setenv("SOC_BOOTSTRAP_ADMIN_SECRET", "short")
        with pytest.raises(ValueError, match="at least 16"):
            bootstrap_admin_key()

        monkeypatch.setenv("SOC_BOOTSTRAP_ADMIN_SECRET", "strong-bootstrap-secret-2026")
        key_id, plaintext, expires_at = bootstrap_admin_key(name="first-admin", expires_days=30)
        assert key_id.startswith("key_")
        assert plaintext.startswith(f"aisoc.{key_id}.")
        assert expires_at is not None

        with pytest.raises(RuntimeError, match="already exists"):
            bootstrap_admin_key(name="second-admin")
    finally:
        dispose_engine()
        get_settings.cache_clear()
