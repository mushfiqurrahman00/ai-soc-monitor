"""In-memory registry for validated declarative detection rules."""

from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path

from backend.app.detection.evaluator import event_matches_rule
from backend.app.detection.rule_loader import DetectionRule, load_rules_from_yaml
from backend.app.models.security_event import SecurityEvent


class RuleRegistry:
    """Read-only collection of validated detection rules."""

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self._rules: tuple[DetectionRule, ...] = tuple(rules)
        self._by_id: dict[str, DetectionRule] = {rule.rule_id: rule for rule in self._rules}

    def all_rules(self) -> list[DetectionRule]:
        return list(self._rules)

    def enabled_rules(self) -> list[DetectionRule]:
        return [rule for rule in self._rules if rule.enabled]

    def get(self, rule_id: str) -> DetectionRule | None:
        return self._by_id.get(rule_id)

    def matching_rules_for_event(self, event: SecurityEvent) -> list[DetectionRule]:
        return [rule for rule in self._rules if event_matches_rule(event, rule)]


@lru_cache
def get_rule_registry() -> RuleRegistry:
    """Return the cached process-wide detection rule registry."""

    return RuleRegistry(load_rules_from_yaml())


def load_registry_from_path(rules_path: Path) -> RuleRegistry:
    """Load an isolated registry from a specific YAML file (useful in tests)."""

    return RuleRegistry(load_rules_from_yaml(rules_path))


def reload_rule_registry() -> RuleRegistry:
    """Clear cache and reload rules from the default YAML file."""

    get_rule_registry.cache_clear()
    return get_rule_registry()
