"""Authenticated API endpoints for threat intelligence lookup and alert enrichment."""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy import select

from backend.app.api.dependencies import DbSession, get_client_ip, require_scope
from backend.app.core.security import APIKeyScope
from backend.app.models.alert import Alert
from backend.app.models.api_key import APIKey
from backend.app.services.enrichment import enrich_alert, get_alert_enrichment_response
from backend.app.threat_intelligence.base import ThreatIntelError
from backend.app.threat_intelligence.manager import get_threat_intel_manager
from backend.app.threat_intelligence.schemas import (
    AlertEnrichRequest,
    AlertEnrichmentResponse,
    IndicatorType,
    NormalizedEnrichment,
)

threat_intel_router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["Threat Intelligence"])
alert_enrichment_router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])

AlertsReadKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ALERTS_READ))]
AlertsManageKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ALERTS_MANAGE))]


@threat_intel_router.get(
    "/lookup",
    response_model=NormalizedEnrichment,
    summary="Look up indicator reputation",
    description=(
        "Requires `alerts:read` scope. Validates and normalizes an IP address, domain, "
        "or file hash (MD5/SHA1/SHA256) and returns cached or newly retrieved reputation data. "
        "Higher `reputation_score` (0-100) indicates higher risk/maliciousness. "
        "By default uses the offline mock provider (`is_mock=true`)."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Normalized reputation enrichment result."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:read scope."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Malformed or unsupported indicator."},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Threat intelligence provider unavailable."},
    },
)
def lookup_indicator(
    db: DbSession,
    _api_key: AlertsReadKey,
    indicator: Annotated[
        str,
        Query(min_length=1, max_length=255, description="IP address, domain name, or MD5/SHA1/SHA256 hash."),
    ],
    indicator_type: Annotated[
        IndicatorType,
        Query(description="Type of indicator: ip, domain, md5, sha1, or sha256."),
    ],
    force_refresh: Annotated[
        bool,
        Query(description="Bypass fresh SQLite cache entry and query provider again."),
    ] = False,
) -> NormalizedEnrichment:
    """Validate an indicator and return cached or fresh threat intelligence data."""

    manager = get_threat_intel_manager()
    try:
        result, _row_id = manager.lookup(
            db,
            indicator,
            indicator_type,
            force_refresh=force_refresh,
            commit=True,
        )
        return result
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None
    except ThreatIntelError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc)[:200] or "Threat intelligence provider is unavailable.",
        ) from None


@alert_enrichment_router.get(
    "/{alert_id}/enrichment",
    response_model=AlertEnrichmentResponse,
    summary="Get enrichment data for an alert",
    description=(
        "Requires `alerts:read` scope. Returns threat intelligence enrichments currently "
        "stored for the alert without triggering new provider lookups."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Persisted alert enrichment summary."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:read scope."},
        status.HTTP_404_NOT_FOUND: {"description": "Alert not found."},
    },
)
def get_alert_enrichment_endpoint(
    alert_id: Annotated[str, Path(min_length=1, max_length=64)],
    db: DbSession,
    _api_key: AlertsReadKey,
) -> AlertEnrichmentResponse:
    """Return cached threat intelligence results linked to an alert."""

    alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    return get_alert_enrichment_response(db, alert)


@alert_enrichment_router.post(
    "/{alert_id}/enrich",
    response_model=AlertEnrichmentResponse,
    summary="Enrich an alert with threat intelligence",
    description=(
        "Requires `alerts:manage` scope. Extracts validated IPs, domains, and hashes "
        "strictly from allowlisted alert/event fields (never `raw_log`, usernames, or secrets), "
        "queries cache/provider safely, persists associations, and writes an `alert.enriched` audit log."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Enrichment results and any per-indicator failures."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:manage scope."},
        status.HTTP_404_NOT_FOUND: {"description": "Alert not found."},
    },
)
def enrich_alert_endpoint(
    alert_id: Annotated[str, Path(min_length=1, max_length=64)],
    request: Request,
    db: DbSession,
    api_key: AlertsManageKey,
    payload: Annotated[AlertEnrichRequest | None, Body()] = None,
) -> AlertEnrichmentResponse:
    """Run indicator enrichment for one security alert."""

    alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )

    force_refresh = payload.force_refresh if payload is not None else False
    return enrich_alert(
        db,
        alert,
        actor_id=api_key.key_id,
        source_ip=get_client_ip(request),
        force_refresh=force_refresh,
    )
