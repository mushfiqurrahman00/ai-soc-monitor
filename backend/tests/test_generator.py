"""Tests for the standalone synthetic security event generator script."""

import json
import urllib.error

import pytest

from backend.app.schemas.security_event import SecurityEventCreate
from scripts import generate_security_events as gen


def test_generated_events_are_valid_and_labeled_synthetic() -> None:
    events = gen.generate_events(10, seed=42)
    assert len(events) == 10

    for item in events:
        validated = SecurityEventCreate.model_validate(item)
        assert validated.event_id.startswith("SYNTH-")
        assert validated.description is not None and validated.description.startswith("[SYNTHETIC]")
        assert validated.raw_log is not None and validated.raw_log.startswith("[SYNTHETIC")
        assert validated.metadata is not None and validated.metadata["synthetic"] is True


def test_generator_covers_all_10_scenarios_without_seed() -> None:
    events = gen.generate_events(10)
    event_types = {event["event_type"] for event in events}
    expected = {scenario["event_type"] for scenario in gen.SCENARIOS}
    assert len(expected) == 10
    assert event_types == expected


def test_dry_run_respects_count_and_makes_no_http_requests(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("SOC_API_KEY", raising=False)

    def _forbid_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Network call must not happen during --dry-run")

    monkeypatch.setattr(gen.urllib.request, "urlopen", _forbid_network)

    exit_code = gen.main(["--count", "4", "--dry-run", "--seed", "7"])
    assert exit_code == 0

    captured = capsys.readouterr()
    assert "generated 4 synthetic event(s)" in captured.out
    json_start = captured.out.index("[")
    parsed = json.loads(captured.out[json_start:])
    assert len(parsed) == 4


def test_severity_weights_and_url_validation() -> None:
    weights = gen.parse_severity_weights("high=5,critical=5")
    events = gen.generate_events(15, severity_weights=weights, seed=1)
    assert {event["severity"] for event in events}.issubset({"high", "critical"})

    with pytest.raises(ValueError):
        gen.parse_severity_weights("unknown=3")
    with pytest.raises(ValueError):
        gen.validate_api_url("file:///C:/Windows/System32")


def test_submit_events_handles_http_and_network_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = gen.generate_events(3, seed=9)

    monkeypatch.setattr(gen, "_post_json", lambda *_a, **_k: (401, {"detail": "unauthorized"}))
    auth_summary = gen.submit_events(
        events, api_url="http://127.0.0.1:8081", api_key="fake-key", delay_seconds=0.0
    )
    assert auth_summary == {"submitted": 3, "created": 0, "duplicates": 0, "failed": 3}

    def _raise_url_error(*_args: object, **_kwargs: object) -> None:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(gen, "_post_json", _raise_url_error)
    net_summary = gen.submit_events(
        events, api_url="http://127.0.0.1:8081", api_key="fake-key", delay_seconds=0.0
    )
    assert net_summary == {"submitted": 3, "created": 0, "duplicates": 0, "failed": 3}
