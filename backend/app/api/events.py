"""Authenticated API endpoints for ingesting, querying, and updating security events."""

from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.exc import IntegrityError

from backend.app.api.dependencies import DbSession, get_client_ip, require_scope
from backend.app.core.security import APIKeyScope
from backend.app.models.api_key import APIKey
from backend.app.models.audit_log import AuditOutcome
from backend.app.models.security_event import EventSeverity, EventStatus, SecurityEvent
from backend.app.schemas.security_event import (
    EVENT_ID_PATTERN,
    SecurityEventBatchItemResult,
    SecurityEventBatchRequest,
    SecurityEventBatchResponse,
    SecurityEventCreate,
    SecurityEventListResponse,
    SecurityEventResponse,
    SecurityEventStatusUpdate,
)
from backend.app.services.audit import record_audit_log
from backend.app.services.detection import safe_run_detection_after_commit

router = APIRouter(prefix="/api/v1/events", tags=["Security Events"])

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100

EventsWriteKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.EVENTS_WRITE))]
EventsReadKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.EVENTS_READ))]
EventsStatusWriteKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.EVENTS_STATUS_WRITE))]


def _is_unique_event_id_conflict(exc: IntegrityError) -> bool:
    """Return True when an IntegrityError represents a duplicate event_id."""

    error_text = str(exc.orig).lower() if exc.orig is not None else str(exc).lower()
    return "unique" in error_text or "event_id" in error_text


def _build_security_event(payload: SecurityEventCreate) -> SecurityEvent:
    return SecurityEvent(
        event_id=payload.event_id,
        timestamp=payload.timestamp,
        received_at=datetime.now(timezone.utc),
        source=payload.source,
        source_type=payload.source_type,
        hostname=payload.hostname,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        username=payload.username,
        event_type=payload.event_type,
        severity=payload.severity.value,
        description=payload.description,
        raw_log=payload.raw_log,
        status=EventStatus.NEW.value,
        event_metadata=payload.metadata,
    )


def _safe_event_id_from_raw(raw_item: Any) -> str | None:
    if not isinstance(raw_item, dict):
        return None
    raw_id = raw_item.get("event_id")
    if not isinstance(raw_id, str):
        return None
    cleaned = raw_id.strip()
    if len(cleaned) <= 128 and EVENT_ID_PATTERN.fullmatch(cleaned):
        return cleaned
    return None


def _format_validation_error(exc: ValidationError) -> str:
    messages: list[str] = []
    for err in exc.errors()[:5]:
        loc = ".".join(str(part) for part in err.get("loc", ()))
        msg = str(err.get("msg", "Invalid value."))
        messages.append(f"{loc}: {msg}" if loc else msg)
    summary = "; ".join(messages) or "Invalid event payload."
    return summary[:300]


@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a security event",
    description=(
        "Requires `events:write` scope. Validates and stores a single security event in SQLite. "
        "The platform assigns `received_at` automatically and sets initial `status` to `new`. "
        "All log fields are stored strictly as untrusted data and are never executed."
    ),
    responses={
        status.HTTP_201_CREATED: {"description": "Security event stored successfully."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks events:write scope."},
        status.HTTP_409_CONFLICT: {"description": "An event with the same event_id already exists."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid event payload."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def create_event(
    payload: SecurityEventCreate,
    request: Request,
    db: DbSession,
    api_key: EventsWriteKey,
) -> SecurityEvent:
    """Persist a validated security event and its audit entry atomically."""

    event = _build_security_event(payload)
    db.add(event)
    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=api_key.key_id,
        action="event.created",
        resource_type="security_event",
        resource_id=payload.event_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=get_client_ip(request),
        details={
            "severity": payload.severity.value,
            "event_type": payload.event_type,
            "source_type": payload.source_type,
        },
        commit=False,
    )

    try:
        db.commit()
        db.refresh(event)
    except IntegrityError as exc:
        db.rollback()
        if _is_unique_event_id_conflict(exc):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Security event with event_id '{payload.event_id}' already exists.",
            ) from None
        raise

    # Run detection only after the event transaction is durably committed.
    safe_run_detection_after_commit([event.event_id])
    return event


@router.post(
    "/batch",
    response_model=SecurityEventBatchResponse,
    status_code=status.HTTP_200_OK,
    summary="Batch ingest security events",
    description=(
        "Requires `events:write` scope. Accepts up to 100 events and processes them with "
        "partial-success semantics using per-item database savepoints. Each item reports "
        "`created`, `duplicate`, or `invalid` without silently dropping failures."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Batch processed with per-item outcomes."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks events:write scope."},
        status.HTTP_413_CONTENT_TOO_LARGE: {"description": "Request body exceeds maximum size."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Malformed request or more than 100 events."},
    },
)
def batch_ingest_events(
    payload: SecurityEventBatchRequest,
    request: Request,
    db: DbSession,
    api_key: EventsWriteKey,
) -> SecurityEventBatchResponse:
    """Validate and ingest up to 100 events using savepoint-isolated partial success."""

    results: list[SecurityEventBatchItemResult] = []
    created_event_ids: list[str] = []
    created_count = 0
    duplicate_count = 0
    invalid_count = 0

    for index, raw_item in enumerate(payload.events):
        if not isinstance(raw_item, dict):
            invalid_count += 1
            results.append(
                SecurityEventBatchItemResult(
                    index=index,
                    event_id=None,
                    outcome="invalid",
                    error="Each event item must be a JSON object.",
                )
            )
            continue

        try:
            validated = SecurityEventCreate.model_validate(raw_item)
        except ValidationError as exc:
            invalid_count += 1
            results.append(
                SecurityEventBatchItemResult(
                    index=index,
                    event_id=_safe_event_id_from_raw(raw_item),
                    outcome="invalid",
                    error=_format_validation_error(exc),
                )
            )
            continue

        event = _build_security_event(validated)
        try:
            # Savepoint isolates duplicate failures so valid items in the batch still persist.
            with db.begin_nested():
                db.add(event)
                db.flush()
        except IntegrityError as exc:
            if _is_unique_event_id_conflict(exc):
                duplicate_count += 1
                results.append(
                    SecurityEventBatchItemResult(
                        index=index,
                        event_id=validated.event_id,
                        outcome="duplicate",
                        error="Security event with this event_id already exists.",
                    )
                )
                continue
            raise

        created_count += 1
        created_event_ids.append(validated.event_id)
        results.append(
            SecurityEventBatchItemResult(
                index=index,
                event_id=validated.event_id,
                outcome="created",
                error=None,
            )
        )

    total_submitted = len(payload.events)
    if total_submitted == 0 or created_count == total_submitted:
        audit_outcome = AuditOutcome.SUCCESS
    elif created_count > 0:
        audit_outcome = AuditOutcome.PARTIAL
    else:
        audit_outcome = AuditOutcome.FAILURE

    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=api_key.key_id,
        action="event.batch_ingested",
        resource_type="security_event",
        resource_id=None,
        outcome=audit_outcome,
        source_ip=get_client_ip(request),
        details={
            "total_submitted": total_submitted,
            "created": created_count,
            "duplicates": duplicate_count,
            "invalid": invalid_count,
        },
        commit=False,
    )
    db.commit()

    # Evaluate only newly created events after the batch transaction commits.
    safe_run_detection_after_commit(created_event_ids)

    return SecurityEventBatchResponse(
        total_submitted=total_submitted,
        created=created_count,
        duplicates=duplicate_count,
        invalid=invalid_count,
        results=results,
    )


@router.get(
    "",
    response_model=SecurityEventListResponse,
    summary="List security events",
    description=(
        "Requires `events:read` scope. Retrieve stored security events using database-level "
        "filtering and pagination. Results are ordered newest first by event timestamp."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Paginated list of matching security events."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks events:read scope."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid filter or pagination parameter."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def list_events(
    db: DbSession,
    _api_key: EventsReadKey,
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_PAGE_LIMIT, description="Maximum number of events to return (1-100)."),
    ] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[
        int,
        Query(ge=0, description="Number of matching events to skip for pagination."),
    ] = 0,
    severity: Annotated[
        EventSeverity | None,
        Query(description="Filter by severity level."),
    ] = None,
    event_type: Annotated[
        str | None,
        Query(min_length=1, max_length=128, description="Filter by event type (case-insensitive)."),
    ] = None,
    hostname: Annotated[
        str | None,
        Query(min_length=1, max_length=255, description="Filter by exact device or server hostname."),
    ] = None,
    event_status: Annotated[
        EventStatus | None,
        Query(alias="status", description="Filter by investigation status."),
    ] = None,
) -> SecurityEventListResponse:
    """Return a filtered, paginated page of security events."""

    conditions: list[ColumnElement[bool]] = []

    if severity is not None:
        conditions.append(SecurityEvent.severity == severity.value)
    if event_type is not None:
        normalized_event_type = event_type.strip().lower()
        if not normalized_event_type:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="event_type filter must not be empty.",
            )
        conditions.append(SecurityEvent.event_type == normalized_event_type)
    if hostname is not None:
        normalized_hostname = hostname.strip()
        if not normalized_hostname:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="hostname filter must not be empty.",
            )
        conditions.append(SecurityEvent.hostname == normalized_hostname)
    if event_status is not None:
        conditions.append(SecurityEvent.status == event_status.value)

    count_query = select(func.count(SecurityEvent.id))
    data_query = select(SecurityEvent)
    if conditions:
        count_query = count_query.where(*conditions)
        data_query = data_query.where(*conditions)

    total = db.execute(count_query).scalar_one()
    items = list(
        db.execute(
            data_query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    return SecurityEventListResponse(
        items=[SecurityEventResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/{event_id}",
    response_model=SecurityEventResponse,
    summary="Get a security event by event_id",
    description="Requires `events:read` scope. Retrieve a single security event using its unique `event_id`.",
    responses={
        status.HTTP_200_OK: {"description": "Matching security event."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks events:read scope."},
        status.HTTP_404_NOT_FOUND: {"description": "No security event found for that event_id."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid event_id parameter."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def get_event(
    event_id: Annotated[
        str,
        Path(min_length=1, max_length=128, description="Unique identifier of the security event."),
    ],
    db: DbSession,
    _api_key: EventsReadKey,
) -> SecurityEvent:
    """Return one security event identified by event_id."""

    event = db.execute(
        select(SecurityEvent).where(SecurityEvent.event_id == event_id)
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )
    return event


@router.patch(
    "/{event_id}/status",
    response_model=SecurityEventResponse,
    summary="Update security event status",
    description=(
        "Requires `events:status:write` scope (not granted by ingestion-only `events:write` keys). "
        "Updates the investigation workflow status and writes an audit record with old and new values. "
        "Deletion of security events is intentionally disabled to preserve audit records."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Event status updated successfully."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "API key lacks events:status:write scope."},
        status.HTTP_404_NOT_FOUND: {"description": "No security event found for that event_id."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid status payload."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def update_event_status(
    event_id: Annotated[
        str,
        Path(min_length=1, max_length=128, description="Unique identifier of the security event."),
    ],
    payload: SecurityEventStatusUpdate,
    request: Request,
    db: DbSession,
    api_key: EventsStatusWriteKey,
) -> SecurityEvent:
    """Update the workflow status of an existing security event and record an audit entry."""

    event = db.execute(
        select(SecurityEvent).where(SecurityEvent.event_id == event_id)
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )

    old_status = event.status
    new_status = payload.status.value
    event.status = new_status

    record_audit_log(
        db,
        actor_type="api_key",
        actor_id=api_key.key_id,
        action="event.status_updated",
        resource_type="security_event",
        resource_id=event.event_id,
        outcome=AuditOutcome.SUCCESS,
        source_ip=get_client_ip(request),
        details={"old_status": old_status, "new_status": new_status},
        commit=False,
    )

    db.commit()
    db.refresh(event)
    return event
