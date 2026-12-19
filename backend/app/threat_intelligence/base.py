"""Abstract provider interface and safe error hierarchy for threat intelligence."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from backend.app.threat_intelligence.schemas import IndicatorType, NormalizedEnrichment


class ThreatIntelError(Exception):
    """Base exception for sanitized threat intelligence provider failures."""


class ProviderUnavailableError(ThreatIntelError):
    """Raised when a configured provider is disabled or unreachable."""


class ProviderRateLimitError(ThreatIntelError):
    """Raised when an external provider rate limit is exceeded."""


class ProviderTimeoutError(ThreatIntelError):
    """Raised when a provider lookup exceeds connect or read timeouts."""


@dataclass(frozen=True)
class ExternalProviderConfig:
    """Timeout and opt-in configuration for optional external providers.

    API keys are supplied exclusively through environment variables and must
    never be logged, persisted in SQLite, or exposed in HTTP responses.
    """

    enabled: bool = False
    connect_timeout_seconds: float = 3.0
    read_timeout_seconds: float = 5.0
    api_key: str | None = None

    def __repr__(self) -> str:
        return (
            f"ExternalProviderConfig(enabled={self.enabled}, "
            f"connect_timeout_seconds={self.connect_timeout_seconds}, "
            f"read_timeout_seconds={self.read_timeout_seconds}, "
            f"api_key_configured={bool(self.api_key)})"
        )


class ThreatIntelProvider(ABC):
    """Common interface implemented by local mock and optional external providers."""

    name: str
    is_mock: bool

    @abstractmethod
    def lookup(self, indicator: str, indicator_type: IndicatorType) -> NormalizedEnrichment:
        """Look up normalized reputation data for a pre-validated indicator."""


class DisabledExternalProvider(ThreatIntelProvider):
    """Safe placeholder enforcing opt-in, timeouts, and non-configured state.

    Real HTTP integrations must subclass this contract with fixed official
    endpoints (never user-supplied URLs) and handle HTTP 429/timeouts safely.
    """

    is_mock = False

    def __init__(self, *, name: str, config: ExternalProviderConfig) -> None:
        self.name = name
        self.config = config

    def lookup(self, indicator: str, indicator_type: IndicatorType) -> NormalizedEnrichment:
        del indicator, indicator_type
        if not self.config.enabled:
            raise ProviderUnavailableError(f"External provider '{self.name}' is disabled.")
        if not self.config.api_key:
            raise ProviderUnavailableError(f"External provider '{self.name}' API key is not configured.")
        raise ProviderUnavailableError(
            f"External provider '{self.name}' HTTP adapter is not implemented in Stage 5."
        )
