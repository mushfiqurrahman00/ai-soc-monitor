"""Administrator-protected read-only audit log retrieval endpoint."""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import ColumnElement, func, select

from backend.app.api.dependencies import DbSession, require_scope
from backend.app.core.security import APIKeyScope
from backend.app.models.api_key import APIKey
from backend.app.models.audit_log import AuditLog, AuditOutcome
from backend.app.schemas.audit_log import AuditLogListResponse, AuditLogResponse

router = APIRouter(prefix="/api/v1/audit-logs", tags=["Audit Logs"])

AdminKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ADMIN))]

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100


def _normalize_query_timestamp(value: datetime, param_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{param_name} must include timezone information (for example, 'Z' or '+00:00').",
        )
    return value.astimezone(timezone.utc)


@router.get(
    "",
    response_model=AuditLogListResponse,
    summary="List audit logs",
    description=(
        "Administrator-only paginated view of append-only audit records. "
        "Modification and deletion of audit records are not exposed via the API."
    ),
    responses={
        status.HTTP_200_OK: {"description": "Paginated list of matching audit logs."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "Administrator scope required."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid filter or date range."},
    },
)
def list_audit_logs(
    db: DbSession,
    _admin_key: AdminKey,
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_PAGE_LIMIT, description="Maximum number of entries to return (1-100)."),
    ] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[
        int,
        Query(ge=0, description="Number of matching entries to skip."),
    ] = 0,
    action: Annotated[
        str | None,
        Query(min_length=1, max_length=64, description="Filter by audit action name."),
    ] = None,
    actor_id: Annotated[
        str | None,
        Query(min_length=1, max_length=128, description="Filter by actor identifier (e.g. key_id)."),
    ] = None,
    resource_type: Annotated[
        str | None,
        Query(min_length=1, max_length=64, description="Filter by resource type."),
    ] = None,
    outcome: Annotated[
        AuditOutcome | None,
        Query(description="Filter by audit outcome."),
    ] = None,
    from_time: Annotated[
        datetime | None,
        Query(description="Include records at or after this timezone-aware timestamp."),
    ] = None,
    to_time: Annotated[
        datetime | None,
        Query(description="Include records at or before this timezone-aware timestamp."),
    ] = None,
) -> AuditLogListResponse:
    """Return a filtered, paginated page of append-only audit logs."""

    conditions: list[ColumnElement[bool]] = []

    if action is not None:
        cleaned_action = action.strip()
        if not cleaned_action:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="action filter must not be empty.",
            )
        conditions.append(AuditLog.action == cleaned_action)

    if actor_id is not None:
        cleaned_actor = actor_id.strip()
        if not cleaned_actor:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="actor_id filter must not be empty.",
            )
        conditions.append(AuditLog.actor_id == cleaned_actor)

    if resource_type is not None:
        cleaned_resource = resource_type.strip()
        if not cleaned_resource:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="resource_type filter must not be empty.",
            )
        conditions.append(AuditLog.resource_type == cleaned_resource)

    if outcome is not None:
        conditions.append(AuditLog.outcome == outcome.value)

    from_utc = _normalize_query_timestamp(from_time, "from_time") if from_time is not None else None
    to_utc = _normalize_query_timestamp(to_time, "to_time") if to_time is not None else None
    if from_utc is not None and to_utc is not None and from_utc > to_utc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="from_time must be earlier than or equal to to_time.",
        )
    if from_utc is not None:
        conditions.append(AuditLog.timestamp >= from_utc)
    if to_utc is not None:
        conditions.append(AuditLog.timestamp <= to_utc)

    count_query = select(func.count(AuditLog.id))
    data_query = select(AuditLog)
    if conditions:
        count_query = count_query.where(*conditions)
        data_query = data_query.where(*conditions)

    total = db.execute(count_query).scalar_one()
    items = list(
        db.execute(
            data_query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    return AuditLogListResponse(
        items=[AuditLogResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )
