"""API endpoints for ingesting, querying, and updating security events."""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.db.session import get_db
from backend.app.models.security_event import EventSeverity, EventStatus, SecurityEvent
from backend.app.schemas.security_event import (
    SecurityEventCreate,
    SecurityEventListResponse,
    SecurityEventResponse,
    SecurityEventStatusUpdate,
)

router = APIRouter(prefix="/api/v1/events", tags=["Security Events"])

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100

DbSession = Annotated[Session, Depends(get_db)]


def _is_unique_event_id_conflict(exc: IntegrityError) -> bool:
    """Return True when an IntegrityError represents a duplicate event_id."""

    error_text = str(exc.orig).lower() if exc.orig is not None else str(exc).lower()
    return "unique" in error_text or "event_id" in error_text


@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a security event",
    description=(
        "Validate and store a single security event in SQLite. "
        "The platform assigns `received_at` automatically and sets initial `status` to `new`. "
        "All log fields are stored strictly as untrusted data and are never executed."
    ),
    responses={
        status.HTTP_201_CREATED: {"description": "Security event stored successfully."},
        status.HTTP_409_CONFLICT: {"description": "An event with the same event_id already exists."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid event payload."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def create_event(payload: SecurityEventCreate, db: DbSession) -> SecurityEvent:
    """Persist a validated security event and return the stored record."""

    event = SecurityEvent(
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

    db.add(event)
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

    return event


@router.get(
    "",
    response_model=SecurityEventListResponse,
    summary="List security events",
    description=(
        "Retrieve stored security events using database-level filtering and pagination. "
        "Results are ordered newest first by event timestamp."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Paginated list of matching security events."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid filter or pagination parameter."},
        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Unexpected database or server error."},
    },
)
def list_events(
    db: DbSession,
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
    description="Retrieve a single security event using its external unique `event_id`.",
    responses={
        status.HTTP_200_OK: {"description": "Matching security event."},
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
        "Update the investigation workflow status of an existing security event. "
        "Deletion of security events is intentionally disabled to preserve audit records."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Event status updated successfully."},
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
    db: DbSession,
) -> SecurityEvent:
    """Update the workflow status of an existing security event."""

    event = db.execute(
        select(SecurityEvent).where(SecurityEvent.event_id == event_id)
    ).scalar_one_or_none()
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )

    event.status = payload.status.value
    db.commit()
    db.refresh(event)
    return event
