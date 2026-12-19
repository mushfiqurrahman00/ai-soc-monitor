"""Shared Pytest fixtures providing an isolated temporary SQLite database and API keys."""

from collections.abc import Callable, Generator, Sequence
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import get_settings
from backend.app.core.security import ADMIN_BOOTSTRAP_SCOPES, APIKeyScope
from backend.app.db.session import dispose_engine, get_session_factory
from backend.app.main import app
from backend.app.models.api_key import APIKey
from backend.app.services.api_keys import create_api_key


@pytest.fixture()
def isolated_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Run the FastAPI app against an isolated temporary SQLite database."""

    test_db = tmp_path / "test_soc_stage3.db"
    monkeypatch.setenv("SOC_DATABASE_URL", f"sqlite:///{test_db.as_posix()}")
    get_settings.cache_clear()
    dispose_engine()

    with TestClient(app) as test_client:
        yield test_client

    dispose_engine()
    get_settings.cache_clear()


@pytest.fixture()
def issue_api_key(
    isolated_client: TestClient,
) -> Callable[..., tuple[APIKey, str]]:
    """Helper fixture to insert scoped API keys directly into the isolated test DB."""

    del isolated_client  # Ensure DB tables are initialized first.

    def _issue(
        *,
        name: str = "test-key",
        scopes: Sequence[APIKeyScope] = (APIKeyScope.EVENTS_READ, APIKeyScope.EVENTS_WRITE),
        description: str | None = None,
        expires_at: datetime | None = None,
        is_active: bool = True,
    ) -> tuple[APIKey, str]:
        with get_session_factory()() as db:
            record, plaintext = create_api_key(
                db,
                name=name,
                scopes=scopes,
                description=description,
                expires_at=expires_at,
                actor_type="bootstrap",
                actor_id="pytest",
                audit_action="api_key.bootstrapped",
            )
            if not is_active:
                record.is_active = False
                db.commit()
                db.refresh(record)
            return record, plaintext

    return _issue


@pytest.fixture()
def admin_headers(issue_api_key: Callable[..., tuple[APIKey, str]]) -> dict[str, str]:
    """Headers authenticated with a full administrator API key."""

    _record, plaintext = issue_api_key(name="pytest-admin", scopes=ADMIN_BOOTSTRAP_SCOPES)
    return {"X-API-Key": plaintext}
