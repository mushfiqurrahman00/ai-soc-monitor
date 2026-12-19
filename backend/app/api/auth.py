"""Administrator-protected API key management endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy import func, select

from backend.app.api.dependencies import DbSession, get_client_ip, require_scope
from backend.app.core.security import APIKeyScope
from backend.app.models.api_key import APIKey
from backend.app.schemas.auth import (
    APIKeyCreate,
    APIKeyCreatedResponse,
    APIKeyListResponse,
    APIKeyResponse,
)
from backend.app.services.api_keys import create_api_key, has_active_admin_key, revoke_api_key

router = APIRouter(prefix="/api/v1/auth/api-keys", tags=["API Key Management"])

AdminKey = Annotated[APIKey, Depends(require_scope(APIKeyScope.ADMIN))]

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100


@router.post(
    "",
    response_model=APIKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new API key",
    description=(
        "Administrator-only endpoint that creates a scoped API key. "
        "The plaintext `api_key` value is returned ONLY once in this response "
        "and only its salted SHA-256 hash is stored in SQLite."
    ),
    responses={
        status.HTTP_201_CREATED: {"description": "API key created; store api_key immediately."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "Administrator scope required."},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Invalid key payload."},
    },
)
def create_key_endpoint(
    payload: APIKeyCreate,
    request: Request,
    db: DbSession,
    admin_key: AdminKey,
) -> APIKeyCreatedResponse:
    """Create a hashed API key and return safe metadata plus the one-time plaintext key."""

    record, plaintext_key = create_api_key(
        db,
        name=payload.name,
        description=payload.description,
        scopes=payload.scopes,
        expires_at=payload.expires_at,
        actor_type="api_key",
        actor_id=admin_key.key_id,
        source_ip=get_client_ip(request),
        audit_action="api_key.created",
    )
    response_data = APIKeyResponse.model_validate(record).model_dump()
    return APIKeyCreatedResponse(**response_data, api_key=plaintext_key)


@router.get(
    "",
    response_model=APIKeyListResponse,
    summary="List API keys",
    description="Administrator-only paginated listing of API key metadata without hashes or secrets.",
    responses={
        status.HTTP_200_OK: {"description": "Paginated list of API keys."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "Administrator scope required."},
    },
)
def list_keys_endpoint(
    db: DbSession,
    _admin_key: AdminKey,
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_PAGE_LIMIT, description="Maximum number of keys to return (1-100)."),
    ] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[
        int,
        Query(ge=0, description="Number of keys to skip for pagination."),
    ] = 0,
) -> APIKeyListResponse:
    """Return paginated safe API key metadata."""

    total = db.execute(select(func.count(APIKey.id))).scalar_one()
    items = list(
        db.execute(
            select(APIKey).order_by(APIKey.created_at.desc(), APIKey.id.desc()).offset(offset).limit(limit)
        )
        .scalars()
        .all()
    )
    return APIKeyListResponse(
        items=[APIKeyResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/{key_id}",
    response_model=APIKeyResponse,
    summary="Get API key metadata",
    description="Administrator-only lookup for safe metadata of one API key (never returns hashes).",
    responses={
        status.HTTP_200_OK: {"description": "API key metadata."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "Administrator scope required."},
        status.HTTP_404_NOT_FOUND: {"description": "API key not found."},
    },
)
def get_key_endpoint(
    key_id: Annotated[str, Path(min_length=1, max_length=64)],
    db: DbSession,
    _admin_key: AdminKey,
) -> APIKey:
    """Retrieve metadata for a single API key by key_id."""

    api_key = db.execute(select(APIKey).where(APIKey.key_id == key_id)).scalar_one_or_none()
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found.",
        )
    return api_key


@router.delete(
    "/{key_id}",
    response_model=APIKeyResponse,
    summary="Revoke an API key",
    description=(
        "Administrator-only soft revocation of an API key. "
        "Keys are marked inactive with `revoked_at` and never physically deleted. "
        "Self-revocation and revoking the last active administrator key are blocked."
    ),
    responses={
        status.HTTP_200_OK: {"description": "API key revoked successfully."},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid API key."},
        status.HTTP_403_FORBIDDEN: {"description": "Administrator scope required."},
        status.HTTP_404_NOT_FOUND: {"description": "API key not found."},
        status.HTTP_409_CONFLICT: {"description": "Already revoked, self-lockout, or last admin key."},
    },
)
def revoke_key_endpoint(
    key_id: Annotated[str, Path(min_length=1, max_length=64)],
    request: Request,
    db: DbSession,
    admin_key: AdminKey,
) -> APIKey:
    """Revoke an API key while preserving its audit history."""

    target_key = db.execute(select(APIKey).where(APIKey.key_id == key_id)).scalar_one_or_none()
    if target_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found.",
        )

    if target_key.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="API key is already revoked.",
        )

    if target_key.key_id == admin_key.key_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot revoke the API key currently being used for authentication.",
        )

    if APIKeyScope.ADMIN.value in (target_key.scopes or []) and not has_active_admin_key(
        db, exclude_key_id=target_key.key_id
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot revoke the last active administrator API key.",
        )

    return revoke_api_key(
        db,
        target_key,
        actor_id=admin_key.key_id,
        source_ip=get_client_ip(request),
    )
