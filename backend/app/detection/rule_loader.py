"""Safe YAML loader and Pydantic validator for declarative detection rules."""

from __future__ import annotations

import logging
import re
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from backend.app.core.config import PROJECT_ROOT
from backend.app.models.security_event import EventSeverity

logger = logging.getLogger(__name__)

DEFAULT_RULES_PATH = PROJECT_ROOT / "detection-rules" / "rules.yaml"

RULE_ID_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9-]{2,63}$")
METADATA_FIELD_PATTERN = re.compile(r"^metadata\.[A-Za-z0-9_]{1,64}$")

ALLOWED_GROUP_FIELDS: frozenset[str] = frozenset(
    {"hostname", "username", "source_ip", "destination_ip", "source", "source_type"}
)
ALLOWED_CONDITION_FIELDS: frozenset[str] = frozenset(
    {
        "source",
        "source_type",
        "hostname",
        "source_ip",
        "destination_ip",
        "username",
        "event_type",
        "severity",
    }
)
ALLOWED_DISTINCT_FIELDS: frozenset[str] = frozenset(
    {"metadata.destination_port", "source_ip", "destination_ip", "hostname", "username"}
)


class DetectionType(StrEnum):
    """Supported deterministic detection strategies."""

    SINGLE_EVENT = "single_event"
    EVENT_THRESHOLD = "event_threshold"
    DISTINCT_FIELD_THRESHOLD = "distinct_field_threshold"


class ConditionOperator(StrEnum):
    """Safe, non-executable operators for optional rule field conditions."""

    EQUALS = "equals"
    IN = "in"
    CONTAINS_CI = "contains_ci"


def _is_allowed_field(field_name: str, base_fields: frozenset[str]) -> bool:
    return field_name in base_fields or bool(METADATA_FIELD_PATTERN.fullmatch(field_name))


class FieldCondition(BaseModel):
    """Declarative comparison against a whitelisted event attribute or metadata key."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(..., min_length=1, max_length=80)
    operator: ConditionOperator
    value: str | int | float | bool | list[str | int | float | bool]

    @field_validator("field")
    @classmethod
    def validate_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not _is_allowed_field(cleaned, ALLOWED_CONDITION_FIELDS):
            raise ValueError(f"Unsupported condition field '{cleaned}'.")
        return cleaned

    @model_validator(mode="after")
    def validate_operator_value(self) -> FieldCondition:
        if self.operator == ConditionOperator.IN:
            if not isinstance(self.value, list) or not self.value:
                raise ValueError("Operator 'in' requires a non-empty list value.")
        elif isinstance(self.value, list):
            raise ValueError(f"Operator '{self.operator.value}' does not accept a list value.")
        elif self.operator == ConditionOperator.CONTAINS_CI and not isinstance(self.value, str):
            raise ValueError("Operator 'contains_ci' requires a string value.")
        return self


class DetectionRule(BaseModel):
    """Validated, data-only detection rule definition."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1, max_length=1000)
    severity: EventSeverity
    enabled: bool = True
    detection_type: DetectionType
    event_types: list[str] = Field(..., min_length=1)
    source_types: list[str] = Field(default_factory=list)
    threshold: int = Field(default=1, ge=1, le=10000)
    time_window_seconds: int = Field(default=300, ge=60, le=86400)
    group_by: list[str] = Field(default_factory=lambda: ["hostname"])
    distinct_field: str | None = Field(default=None, max_length=80)
    conditions: list[FieldCondition] = Field(default_factory=list)
    alert_title: str = Field(..., min_length=1, max_length=200)
    alert_description: str = Field(..., min_length=1, max_length=2000)

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not RULE_ID_PATTERN.fullmatch(cleaned):
            raise ValueError("rule_id must contain only uppercase letters, digits, and hyphens.")
        return cleaned

    @field_validator("event_types")
    @classmethod
    def normalize_event_types(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip().lower() for item in value if isinstance(item, str) and item.strip()]
        if not cleaned:
            raise ValueError("event_types must contain at least one non-empty value.")
        return list(dict.fromkeys(cleaned))

    @field_validator("source_types")
    @classmethod
    def normalize_source_types(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip().lower() for item in value if isinstance(item, str) and item.strip()]
        return list(dict.fromkeys(cleaned))

    @field_validator("group_by")
    @classmethod
    def validate_group_by(cls, value: list[str]) -> list[str]:
        deduped: list[str] = []
        for raw_field in value:
            cleaned = raw_field.strip()
            if cleaned not in ALLOWED_GROUP_FIELDS:
                raise ValueError(f"Unsupported group_by field '{cleaned}'.")
            if cleaned not in deduped:
                deduped.append(cleaned)
        return deduped

    @field_validator("distinct_field")
    @classmethod
    def validate_distinct_field(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if cleaned not in ALLOWED_DISTINCT_FIELDS:
            raise ValueError(f"Unsupported distinct_field '{cleaned}'.")
        return cleaned

    @model_validator(mode="after")
    def validate_rule_consistency(self) -> DetectionRule:
        if self.detection_type == DetectionType.DISTINCT_FIELD_THRESHOLD and not self.distinct_field:
            raise ValueError("distinct_field_threshold rules require distinct_field.")
        if self.detection_type == DetectionType.SINGLE_EVENT and self.threshold != 1:
            raise ValueError("single_event rules must have threshold equal to 1.")
        return self


def parse_rules_data(raw_data: Any) -> list[DetectionRule]:
    """Validate raw decoded YAML/dict rule entries, skipping invalid items safely."""

    if raw_data is None:
        return []
    if not isinstance(raw_data, dict):
        logger.error("Detection rules document must be a mapping containing a 'rules' list.")
        return []

    raw_rules = raw_data.get("rules")
    if not isinstance(raw_rules, list):
        logger.error("Detection rules document is missing a valid 'rules' list.")
        return []

    valid_rules: list[DetectionRule] = []
    seen_ids: set[str] = set()

    for index, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            logger.error("Skipping invalid detection rule at index %d: entry is not a mapping.", index)
            continue
        try:
            rule = DetectionRule.model_validate(entry)
        except ValidationError as exc:
            error_fields = ", ".join(
                ".".join(str(part) for part in err.get("loc", ())) or "rule"
                for err in exc.errors()[:5]
            )
            logger.error(
                "Skipping invalid detection rule at index %d (invalid fields: %s).",
                index,
                error_fields,
            )
            continue

        if rule.rule_id in seen_ids:
            logger.error("Skipping duplicate detection rule_id '%s' at index %d.", rule.rule_id, index)
            continue
        seen_ids.add(rule.rule_id)
        valid_rules.append(rule)

    return valid_rules


def load_rules_from_yaml(rules_path: Path | None = None) -> list[DetectionRule]:
    """Load and validate detection rules safely from YAML using yaml.safe_load()."""

    path = rules_path or DEFAULT_RULES_PATH
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.error("Unable to read detection rules file (%s).", type(exc).__name__)
        return []

    try:
        raw_data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        logger.error("Failed to parse detection rules YAML (%s).", type(exc).__name__)
        return []

    return parse_rules_data(raw_data)
