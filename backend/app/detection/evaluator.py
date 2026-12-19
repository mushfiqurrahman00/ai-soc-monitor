"""Pure, data-only rule matching, grouping, fingerprinting, and evidence helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from backend.app.detection.rule_loader import (
    ConditionOperator,
    DetectionRule,
    FieldCondition,
)
from backend.app.models.security_event import SecurityEvent

MAX_EVIDENCE_EVENT_IDS = 25
MAX_EVIDENCE_VALUES = 50


def extract_field_value(event: SecurityEvent, field_name: str) -> Any:
    """Safely read a whitelisted SecurityEvent attribute or single-level metadata key."""

    if field_name.startswith("metadata."):
        meta_key = field_name.split(".", 1)[1]
        if isinstance(event.event_metadata, dict):
            return event.event_metadata.get(meta_key)
        return None

    allowed_direct = {
        "source": event.source,
        "source_type": event.source_type,
        "hostname": event.hostname,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "event_type": event.event_type,
        "severity": event.severity,
    }
    return allowed_direct.get(field_name)


def evaluate_condition(event: SecurityEvent, condition: FieldCondition) -> bool:
    """Evaluate one declarative condition without dynamic code execution."""

    actual = extract_field_value(event, condition.field)
    expected = condition.value

    if condition.operator == ConditionOperator.EQUALS:
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.strip().lower() == expected.strip().lower()
        return actual == expected

    if condition.operator == ConditionOperator.IN:
        if not isinstance(expected, list):
            return False
        if isinstance(actual, str):
            lowered_actual = actual.strip().lower()
            return any(
                isinstance(candidate, str) and lowered_actual == candidate.strip().lower()
                for candidate in expected
            )
        return actual in expected

    if condition.operator == ConditionOperator.CONTAINS_CI:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return expected.lower() in actual.lower()

    return False


def event_matches_rule(event: SecurityEvent, rule: DetectionRule) -> bool:
    """Return True if an event matches an enabled rule's filters and conditions."""

    if not rule.enabled:
        return False
    if event.event_type.lower() not in rule.event_types:
        return False
    if rule.source_types and event.source_type.lower() not in rule.source_types:
        return False
    return all(evaluate_condition(event, condition) for condition in rule.conditions)


def extract_group_values(event: SecurityEvent, rule: DetectionRule) -> dict[str, str | None]:
    """Extract normalized grouping values used to isolate distinct entities."""

    values: dict[str, str | None] = {}
    for field_name in rule.group_by:
        raw_value = extract_field_value(event, field_name)
        if raw_value is None:
            values[field_name] = None
        else:
            cleaned = str(raw_value).strip()
            if field_name in ("hostname", "username", "source", "source_type"):
                values[field_name] = cleaned.lower() if cleaned else None
            else:
                values[field_name] = cleaned or None
    return values


def compute_group_hash(rule: DetectionRule, group_values: dict[str, str | None]) -> str:
    """Compute a stable 24-hex-character hash representing rule + grouping entity."""

    canonical = json.dumps(
        {"rule_id": rule.rule_id, "group": group_values},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def compute_fingerprint_prefix(rule: DetectionRule, group_values: dict[str, str | None]) -> str:
    """Return the index-friendly fingerprint prefix shared across buckets for one entity."""

    group_hash = compute_group_hash(rule, group_values)
    return f"fp:{rule.rule_id}:{group_hash}:"


def compute_fingerprint(
    rule: DetectionRule,
    group_values: dict[str, str | None],
    event_ts: datetime,
) -> str:
    """Compute a deterministic alert deduplication fingerprint for one window bucket."""

    ts_utc = event_ts.replace(tzinfo=timezone.utc) if event_ts.tzinfo is None else event_ts.astimezone(timezone.utc)
    bucket = int(ts_utc.timestamp()) // rule.time_window_seconds
    return f"{compute_fingerprint_prefix(rule, group_values)}{bucket}"


def _is_valid_port(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def collect_distinct_ports(events: Sequence[SecurityEvent]) -> tuple[list[int], int]:
    """Compute distinct destination ports across matching port_scan events.

    Supports three harmless metadata shapes:
    - ``metadata.destination_port``: integer port per event
    - ``metadata.destination_ports``: list of integer ports
    - ``metadata.distinct_ports``: pre-aggregated integer port count summary
    """

    ports: set[int] = set()
    max_summary_count = 0

    for event in events:
        meta = event.event_metadata
        if not isinstance(meta, dict):
            continue

        single_port = meta.get("destination_port")
        if _is_valid_port(single_port):
            ports.add(single_port)

        port_list = meta.get("destination_ports")
        if isinstance(port_list, list):
            for candidate in port_list[:500]:
                if _is_valid_port(candidate):
                    ports.add(candidate)

        summary_count = meta.get("distinct_ports")
        if isinstance(summary_count, int) and not isinstance(summary_count, bool) and summary_count > 0:
            max_summary_count = max(max_summary_count, summary_count)

    effective_count = max(len(ports), max_summary_count)
    return sorted(ports)[:MAX_EVIDENCE_VALUES], effective_count


def collect_distinct_values(
    events: Sequence[SecurityEvent],
    field_name: str,
) -> tuple[list[Any], int]:
    """Count distinct values for a rule's distinct_field safely."""

    if field_name == "metadata.destination_port":
        return collect_distinct_ports(events)

    seen: list[Any] = []
    seen_keys: set[str] = set()
    for event in events:
        value = extract_field_value(event, field_name)
        if value is None:
            continue
        key = json.dumps(value, sort_keys=True, default=str)
        if key not in seen_keys:
            seen_keys.add(key)
            seen.append(value)
    return seen[:MAX_EVIDENCE_VALUES], len(seen_keys)


def build_evidence(
    rule: DetectionRule,
    matched_events: Sequence[SecurityEvent],
    group_values: dict[str, str | None],
    *,
    distinct_count: int | None = None,
    sample_values: list[Any] | None = None,
) -> dict[str, Any]:
    """Build compact structured evidence without copying raw log payloads."""

    event_ids = list(dict.fromkeys(event.event_id for event in matched_events))
    usernames = sorted({event.username for event in matched_events if event.username})[:10]
    hostnames = sorted({event.hostname for event in matched_events if event.hostname})[:10]
    source_ips = sorted({event.source_ip for event in matched_events if event.source_ip})[:10]

    evidence: dict[str, Any] = {
        "rule_id": rule.rule_id,
        "detection_type": rule.detection_type.value,
        "group": group_values,
        "matched_event_ids": event_ids[-MAX_EVIDENCE_EVENT_IDS:],
        "window_seconds": rule.time_window_seconds,
        "threshold": rule.threshold,
    }
    if usernames:
        evidence["usernames"] = usernames
    if hostnames:
        evidence["hostnames"] = hostnames
    if source_ips:
        evidence["source_ips"] = source_ips
    if distinct_count is not None:
        evidence["distinct_count"] = distinct_count
    if sample_values:
        evidence["sample_distinct_values"] = sample_values[:MAX_EVIDENCE_VALUES]
    return evidence
