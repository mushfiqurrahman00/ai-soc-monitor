"""Authenticated API endpoints for alerts and read-only detection rule inspection."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy import ColumnElement, func, select

from backend.app.api.dependencies import DbSession, get_client_ip, require_scope
from backend.app.core.security import APIKeyScope
from backend.app.detection.registry import get_rule_registry
from backend.app.models.alert import Alert, alert_events
from backend.app.models.api_key import APIKey
from backend.app.models.security_event import EventSeverity, EventStatus, SecurityEvent
from backend.app.schemas.alert import (
    AlertDetailResponse,
    AlertEventRef,
    AlertListResponse,
    AlertResponse,
    AlertStatusUpdate,
    DetectionRuleListResponse,
    DetectionRuleResponse,
)
from backend.app.services.detection import update_alert_status
from backend.app.services.enrichment import get_alert_enrichments_safe

alerts_router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])
detection_router = APIRouter(prefix="/api/v1/detection", tags=["Detection Rules"])

AlertsReadKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ALERTS_READ))]
AlertsManageKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ALERTS_MANAGE))]

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100
MAX_DETAIL_EVENTS = 100


@alerts_router.get(
    "",
    response_model=AlertListResponse,
    summary="List security alerts",
    description="Requires `alerts:read` scope. Returns filtered, paginated detection alerts.",
    responses={
        status.HTTP_200_OK: {"description": "Paginated list of matching alerts."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:read scope."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid filter or pagination parameter."},
    },
)
def list_alerts(
    db: DbSession,
    _api_key: AlertsReadKey,
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_PAGE_LIMIT, description="Maximum number of alerts to return (1-100)."),
    ] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[
        int,
        Query(ge=0, description="Number of matching alerts to skip."),
    ] = 0,
    severity: Annotated[EventSeverity | None, Query(description="Filter by severity.")] = None,
    alert_status: Annotated[
        EventStatus | None,
        Query(alias="status", description="Filter by triage status."),
    ] = None,
    rule_id: Annotated[
        str | None,
        Query(min_length=1, max_length=64, description="Filter by detection rule_id."),
    ] = None,
    source_hostname: Annotated[
        str | None,
        Query(min_length=1, max_length=255, description="Filter by exact source hostname."),
    ] = None,
) -> AlertListResponse:
    """Return a filtered, paginated page of alerts ordered newest first."""

    conditions: list[ColumnElement[bool]] = []

    if severity is not None:
        conditions.append(Alert.severity == severity.value)
    if alert_status is not None:
        conditions.append(Alert.status == alert_status.value)
    if rule_id is not None:
        cleaned_rule_id = rule_id.strip().upper()
        if not cleaned_rule_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="rule_id filter must not be empty.",
            )
        conditions.append(Alert.rule_id == cleaned_rule_id)
    if source_hostname is not None:
        cleaned_host = source_hostname.strip()
        if not cleaned_host:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="source_hostname filter must not be empty.",
            )
        conditions.append(Alert.source_hostname == cleaned_host)

    count_query = select(func.count(Alert.id))
    data_query = select(Alert)
    if conditions:
        count_query = count_query.where(*conditions)
        data_query = data_query.where(*conditions)

    total = db.execute(count_query).scalar_one()
    items = list(
        db.execute(
            data_query.order_by(Alert.last_seen.desc(), Alert.id.desc())
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    return AlertListResponse(
        items=[AlertResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@alerts_router.get(
    "/{alert_id}",
    response_model=AlertDetailResponse,
    summary="Get alert details",
    description=(
        "Requires `alerts:read` scope. Returns one alert together with evidence and "
        "up to 100 most recent linked event references (without duplicating raw logs)."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Matching alert details."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:read scope."},
        status.HTTP_404_NOT_FOUND: {"description": "Alert not found."},
    },
)
def get_alert(
    alert_id: Annotated[str, Path(min_length=1, max_length=64)],
    db: DbSession,
    _api_key: AlertsReadKey,
) -> AlertDetailResponse:
    """Retrieve one alert and its linked security event references."""

    alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )

    linked_events = list(
        db.execute(
            select(SecurityEvent)
            .join(alert_events, alert_events.c.security_event_id == SecurityEvent.id)
            .where(alert_events.c.alert_id == alert.id)
            .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
            .limit(MAX_DETAIL_EVENTS)
        )
        .scalars()
        .all()
    )

    base_data = AlertResponse.model_validate(alert).model_dump()
    return AlertDetailResponse(
        **base_data,
        events=[AlertEventRef.model_validate(ev) for ev in linked_events],
        enrichments=get_alert_enrichments_safe(db, alert.id),
    )


@alerts_router.patch(
    "/{alert_id}/status",
    response_model=AlertResponse,
    summary="Update alert status",
    description=(
        "Requires `alerts:manage` scope. Updates alert triage status and writes an "
        "audit log record containing old and new status values. Alert deletion is disabled."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Alert status updated."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:manage scope."},
        status.HTTP_404_NOT_FOUND: {"description": "Alert not found."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid status value."},
    },
)
def patch_alert_status(
    alert_id: Annotated[str, Path(min_length=1, max_length=64)],
    payload: AlertStatusUpdate,
    request: Request,
    db: DbSession,
    api_key: AlertsManageKey,
) -> Alert:
    """Update the workflow status of an alert and record an audit trail entry."""

    alert = db.execute(select(Alert).where(Alert.alert_id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )

    return update_alert_status(
        db,
        alert,
        new_status=payload.status,
        actor_id=api_key.key_id,
        source_ip=get_client_ip(request),
    )


@detection_router.get(
    "/rules",
    response_model=DetectionRuleListResponse,
    summary="List loaded detection rules",
    description=(
        "Requires `alerts:read` scope. Returns safe metadata for loaded detection rules "
        "without exposing internal filesystem paths."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Loaded detection rule definitions."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks alerts:read scope."},
    },
)
def list_detection_rules(
    _api_key: AlertsReadKey,
) -> DetectionRuleListResponse:
    """Return metadata for enabled detection rules."""

    rules = get_rule_registry().enabled_rules()
    items = [
        DetectionRuleResponse(
            rule_id=rule.rule_id,
            name=rule.name,
            description=rule.description,
            severity=rule.severity,
            enabled=rule.enabled,
            detection_type=rule.detection_type.value,
        )
        for rule in rules
    ]
    return DetectionRuleListResponse(items=items, total=len(items))
