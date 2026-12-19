"""Threat intelligence manager orchestrating validation, caching, and providers."""

from __future__ import annotations

from datetime import timedelta
from functools import lru_cache

from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.db.types import utc_now
from backend.app.threat_intelligence.base import (
    DisabledExternalProvider,
    ExternalProviderConfig,
    ProviderUnavailableError,
    ThreatIntelProvider,
)
from backend.app.threat_intelligence.cache import (
    enrichment_model_to_schema,
    get_fresh_cached_enrichment,
    upsert_enrichment_cache,
)
from backend.app.threat_intelligence.mock_provider import MockThreatIntelProvider
from backend.app.threat_intelligence.schemas import (
    IndicatorType,
    NormalizedEnrichment,
    normalize_and_validate_indicator,
)


class ThreatIntelManager:
    """Coordinates indicator validation, SQLite TTL caching, and provider lookups."""

    def __init__(
        self,
        provider: ThreatIntelProvider,
        *,
        cache_ttl_seconds: int = 3600,
    ) -> None:
        self.provider = provider
        self.cache_ttl_seconds = cache_ttl_seconds

    def lookup(
        self,
        db: Session,
        raw_indicator: str,
        indicator_type: IndicatorType,
        *,
        force_refresh: bool = False,
        commit: bool = True,
    ) -> tuple[NormalizedEnrichment, int]:
        """Validate, check cache, query provider on miss/expiry, and persist result.

        Returns ``(normalized_enrichment, enrichment_row_id)``.
        Raises ``ValueError`` for malformed indicators and ``ThreatIntelError``
        for provider errors.
        """

        indicator = normalize_and_validate_indicator(raw_indicator, indicator_type)
        now = utc_now()

        if not force_refresh:
            cached = get_fresh_cached_enrichment(
                db,
                indicator=indicator,
                indicator_type=indicator_type,
                provider_name=self.provider.name,
                now=now,
            )
            if cached is not None:
                return enrichment_model_to_schema(cached, cached=True), cached.id

        result = self.provider.lookup(indicator, indicator_type)
        # Enforce configured TTL bounds cleanly even for custom providers.
        if result.expires_at <= result.last_checked:
            result = result.model_copy(
                update={"expires_at": result.last_checked + timedelta(seconds=self.cache_ttl_seconds)}
            )

        record = upsert_enrichment_cache(db, result)
        if commit:
            db.commit()
            db.refresh(record)
        return enrichment_model_to_schema(record, cached=False), record.id


def _build_configured_provider() -> ThreatIntelProvider:
    settings = get_settings()
    provider_name = settings.threat_intel_provider.strip().lower()

    if not settings.threat_intel_enabled:
        return DisabledExternalProvider(
            name="disabled",
            config=ExternalProviderConfig(enabled=False),
        )

    if provider_name == "mock":
        return MockThreatIntelProvider(ttl_seconds=settings.threat_intel_cache_ttl_seconds)

    # Static allowlist prevents arbitrary URLs or dynamic module loading.
    key_map = {
        "virustotal": settings.virustotal_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
    }
    if provider_name in key_map:
        return DisabledExternalProvider(
            name=provider_name,
            config=ExternalProviderConfig(
                enabled=settings.threat_intel_external_enabled,
                connect_timeout_seconds=settings.threat_intel_connect_timeout_seconds,
                read_timeout_seconds=settings.threat_intel_read_timeout_seconds,
                api_key=key_map[provider_name],
            ),
        )

    raise ProviderUnavailableError("Configured threat intelligence provider is not supported.")


@lru_cache
def get_threat_intel_manager() -> ThreatIntelManager:
    """Return the cached process-wide ThreatIntelManager."""

    settings = get_settings()
    provider = _build_configured_provider()
    return ThreatIntelManager(
        provider=provider,
        cache_ttl_seconds=settings.threat_intel_cache_ttl_seconds,
    )


def reset_threat_intel_manager() -> None:
    """Clear the cached manager instance (useful when config changes in tests)."""

    get_threat_intel_manager.cache_clear()
