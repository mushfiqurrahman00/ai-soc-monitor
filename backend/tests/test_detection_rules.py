"""Tests for safe YAML detection rule loading, validation, and filtering."""

from datetime import datetime, timezone
from pathlib import Path

from backend.app.detection.evaluator import event_matches_rule
from backend.app.detection.registry import get_rule_registry, reload_rule_registry
from backend.app.detection.rule_loader import (
    DetectionRule,
    load_rules_from_yaml,
    parse_rules_data,
)
from backend.app.models.security_event import SecurityEvent


def _make_event(**overrides: object) -> SecurityEvent:
    defaults: dict[str, object] = {
        "event_id": "EVT-RULE-1",
        "timestamp": datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc),
        "source": "Test Source",
        "source_type": "endpoint",
        "hostname": "HOST-01",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "username": "alice",
        "event_type": "failed_login",
        "severity": "medium",
        "event_metadata": {"tool": "powershell", "attempts": 5},
    }
    defaults.update(overrides)
    return SecurityEvent(**defaults)


def test_all_eight_default_rules_load_correctly() -> None:
    registry = reload_rule_registry()
    rules = registry.all_rules()
    rule_ids = {rule.rule_id for rule in rules}

    expected_ids = {
        "SOC-AUTH-001",
        "SOC-SSH-001",
        "SOC-RDP-001",
        "SOC-EXEC-001",
        "SOC-NET-001",
        "SOC-PRIV-001",
        "SOC-NET-002",
        "SOC-FIM-001",
    }
    assert expected_ids == rule_ids
    assert len(registry.enabled_rules()) == 8
    assert registry.get("SOC-PRIV-001").severity.value == "critical"  # type: ignore[union-attr]
    assert get_rule_registry().get("SOC-AUTH-001").threshold == 5  # type: ignore[union-attr]


def test_disabled_rule_does_not_match() -> None:
    rule = DetectionRule.model_validate(
        {
            "rule_id": "SOC-TEST-OFF",
            "name": "Disabled Rule",
            "description": "Should never match.",
            "severity": "low",
            "enabled": False,
            "detection_type": "single_event",
            "event_types": ["failed_login"],
            "threshold": 1,
            "time_window_seconds": 300,
            "group_by": ["hostname"],
            "alert_title": "Disabled",
            "alert_description": "Disabled",
        }
    )
    assert event_matches_rule(_make_event(event_type="failed_login"), rule) is False


def test_invalid_rules_are_skipped_safely_without_crashing() -> None:
    raw = {
        "rules": [
            # Valid rule
            {
                "rule_id": "SOC-VALID-001",
                "name": "Valid Rule",
                "description": "Valid test rule.",
                "severity": "low",
                "enabled": True,
                "detection_type": "single_event",
                "event_types": ["test_event"],
                "threshold": 1,
                "time_window_seconds": 300,
                "group_by": ["hostname"],
                "alert_title": "Valid",
                "alert_description": "Valid alert.",
            },
            # Duplicate rule_id
            {
                "rule_id": "SOC-VALID-001",
                "name": "Duplicate",
                "description": "Should be skipped.",
                "severity": "low",
                "enabled": True,
                "detection_type": "single_event",
                "event_types": ["test_event"],
                "threshold": 1,
                "time_window_seconds": 300,
                "group_by": ["hostname"],
                "alert_title": "Dup",
                "alert_description": "Dup.",
            },
            # Unsupported group_by field
            {
                "rule_id": "SOC-BAD-GROUP",
                "name": "Bad Group",
                "description": "Invalid group_by.",
                "severity": "high",
                "detection_type": "single_event",
                "event_types": ["test_event"],
                "group_by": ["__class__"],
                "alert_title": "Bad",
                "alert_description": "Bad.",
            },
            # Missing distinct_field
            {
                "rule_id": "SOC-BAD-DIST",
                "name": "Missing Distinct",
                "description": "Missing distinct_field.",
                "severity": "medium",
                "detection_type": "distinct_field_threshold",
                "event_types": ["port_scan"],
                "threshold": 10,
                "alert_title": "Bad",
                "alert_description": "Bad.",
            },
            # Invalid severity and unexpected exec field
            {
                "rule_id": "SOC-BAD-SEV",
                "name": "Bad Severity",
                "description": "Bad severity.",
                "severity": "extreme",
                "detection_type": "single_event",
                "event_types": ["test_event"],
                "command": "whoami",
                "alert_title": "Bad",
                "alert_description": "Bad.",
            },
            "not-a-dict",
        ]
    }
    loaded = parse_rules_data(raw)
    assert [r.rule_id for r in loaded] == ["SOC-VALID-001"]


def test_unsafe_yaml_and_missing_file_fail_safely(tmp_path: Path) -> None:
    malicious_yaml = tmp_path / "unsafe.yaml"
    malicious_yaml.write_text(
        "rules:\n  - !!python/object/apply:os.system ['echo pwned']\n",
        encoding="utf-8",
    )
    assert load_rules_from_yaml(malicious_yaml) == []
    assert load_rules_from_yaml(tmp_path / "missing.yaml") == []


def test_rule_source_type_and_field_conditions_work() -> None:
    rule = DetectionRule.model_validate(
        {
            "rule_id": "SOC-COND-001",
            "name": "Conditional Rule",
            "description": "Checks source_type and metadata conditions.",
            "severity": "high",
            "enabled": True,
            "detection_type": "single_event",
            "event_types": ["failed_login"],
            "source_types": ["endpoint"],
            "conditions": [
                {"field": "severity", "operator": "in", "value": ["medium", "high"]},
                {"field": "metadata.tool", "operator": "contains_ci", "value": "POWER"},
                {"field": "metadata.attempts", "operator": "equals", "value": 5},
            ],
            "alert_title": "Conditional Match",
            "alert_description": "Matched conditions.",
        }
    )
    assert event_matches_rule(_make_event(), rule) is True
    assert event_matches_rule(_make_event(source_type="network"), rule) is False
    assert event_matches_rule(_make_event(severity="low"), rule) is False
    assert event_matches_rule(_make_event(event_metadata={"tool": "bash", "attempts": 5}), rule) is False
