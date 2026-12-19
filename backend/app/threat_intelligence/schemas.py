"""Pydantic schemas and strict validation for threat intelligence indicators."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

MD5_PATTERN = re.compile(r"^[0-9a-f]{32}$")
SHA1_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_TLD_PATTERN = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


class IndicatorType(StrEnum):
    """Supported threat intelligence indicator types."""

    IP = "ip"
    DOMAIN = "domain"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class Verdict(StrEnum):
    """Normalized reputation verdict."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"


def _reject_control_and_url_chars(value: str) -> str:
    if "\x00" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Indicator contains invalid control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Indicator must not be empty.")
    if "://" in cleaned or "/" in cleaned or "\\" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned:
        raise ValueError("Indicator must be a raw IP, domain, or hash (URLs are not allowed).")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Indicator must not contain whitespace.")
    return cleaned


def normalize_ip(raw_value: str) -> str:
    cleaned = _reject_control_and_url_chars(raw_value)
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError("Indicator must be a valid IPv4 or IPv6 address.") from exc


def normalize_domain(raw_value: str) -> str:
    cleaned = _reject_control_and_url_chars(raw_value).lower()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if not cleaned or len(cleaned) > 253 or ":" in cleaned:
        raise ValueError("Indicator must be a valid domain name.")

    # Reject IP literals disguised as domain names.
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ValueError("IP address provided where a domain name was expected.")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise ValueError("Domain name must contain at least two labels.")
    for label in labels:
        if not DOMAIN_LABEL_PATTERN.fullmatch(label):
            raise ValueError("Domain name contains invalid label formatting or characters.")
    if not DOMAIN_TLD_PATTERN.fullmatch(labels[-1]):
        raise ValueError("Domain name has an invalid top-level domain.")
    return cleaned


def normalize_hash(raw_value: str, expected_type: IndicatorType) -> str:
    cleaned = _reject_control_and_url_chars(raw_value).lower()
    patterns = {
        IndicatorType.MD5: (MD5_PATTERN, "32 hexadecimal characters"),
        IndicatorType.SHA1: (SHA1_PATTERN, "40 hexadecimal characters"),
        IndicatorType.SHA256: (SHA256_PATTERN, "64 hexadecimal characters"),
    }
    pattern, description = patterns[expected_type]
    if not pattern.fullmatch(cleaned):
        raise ValueError(f"{expected_type.value.upper()} hash must be {description}.")
    return cleaned


def normalize_and_validate_indicator(raw_indicator: str, indicator_type: IndicatorType) -> str:
    """Validate and canonicalize an indicator strictly according to its type."""

    if indicator_type == IndicatorType.IP:
        return normalize_ip(raw_indicator)
    if indicator_type == IndicatorType.DOMAIN:
        return normalize_domain(raw_indicator)
    return normalize_hash(raw_indicator, indicator_type)


def classify_hash_value(raw_value: str) -> tuple[str, IndicatorType] | None:
    """Classify a raw hex string as MD5, SHA1, or SHA256 if valid."""

    try:
        cleaned = _reject_control_and_url_chars(raw_value).lower()
    except ValueError:
        return None
    if MD5_PATTERN.fullmatch(cleaned):
        return cleaned, IndicatorType.MD5
    if SHA1_PATTERN.fullmatch(cleaned):
        return cleaned, IndicatorType.SHA1
    if SHA256_PATTERN.fullmatch(cleaned):
        return cleaned, IndicatorType.SHA256
    return None


class NormalizedEnrichment(BaseModel):
    """Normalized reputation result returned by any threat intelligence provider.

    Reputation score semantics (risk/maliciousness scale):
    - 0: no known risk / completely clean (or no signal when verdict='unknown')
    - 1-29: clean / minimal observed risk
    - 30-69: suspicious / moderate risk (warrants analyst review)
    - 70-100: malicious / high risk
    """

    model_config = ConfigDict(from_attributes=True)

    indicator: str
    indicator_type: IndicatorType
    reputation_score: int = Field(
        ge=0,
        le=100,
        description="Risk score from 0 (clean/no signal) to 100 (highest maliciousness).",
    )
    verdict: Verdict
    categories: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    provider: str
    is_mock: bool = Field(description="True when result comes from the offline simulated provider.")
    last_checked: datetime
    expires_at: datetime
    cached: bool = Field(default=False, description="True when served from a fresh SQLite cache entry.")
    simulated_notice: str | None = Field(
        default=None,
        description="Present when is_mock=True to clarify data is simulated.",
    )


class EnrichmentFailure(BaseModel):
    """Sanitized failure detail for one indicator during alert enrichment."""

    indicator: str
    indicator_type: IndicatorType
    provider: str
    error: str


class AlertEnrichRequest(BaseModel):
    """Optional request body for POST /api/v1/alerts/{alert_id}/enrich."""

    model_config = ConfigDict(extra="forbid")

    force_refresh: bool = Field(
        default=False,
        description="When true, bypass fresh cache entries and query the provider again.",
    )


class AlertEnrichmentResponse(BaseModel):
    """Structured enrichment summary associated with a security alert."""

    alert_id: str
    total_indicators: int = Field(ge=0)
    enriched_count: int = Field(ge=0)
    cached_count: int = Field(ge=0)
    failed_count: int = Field(ge=0)
    enrichments: list[NormalizedEnrichment] = Field(default_factory=list)
    failures: list[EnrichmentFailure] = Field(default_factory=list)
