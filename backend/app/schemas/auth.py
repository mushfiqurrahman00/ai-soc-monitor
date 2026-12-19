"""Pydantic v2 schemas for API key creation and safe metadata responses."""

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.core.security import APIKeyScope
from backend.app.db.types import utc_now


class APIKeyCreate(BaseModel):
    """Payload for creating a new scoped API key."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "name": "office-windows-collector",
                    "description": "Ingestion-only key for office endpoint collector.",
                    "scopes": ["events:write"],
                    "expires_at": None,
                }
            ]
        },
    )

    name: str = Field(..., min_length=1, max_length=128, description="Human-readable key name.")
    description: str | None = Field(
        default=None,
        max_length=1000,
        description="Optional description of what client uses this key.",
    )
    scopes: list[APIKeyScope] = Field(
        ...,
        min_length=1,
        description="Explicit scopes granted to the key.",
    )
    expires_at: datetime | None = Field(
        default=None,
        description="Optional future UTC/timezone-aware expiration timestamp.",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must not be empty.")
        if "\x00" in cleaned:
            raise ValueError("name must not contain null characters.")
        return cleaned

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value:
            raise ValueError("description must not contain null characters.")
        cleaned = value.strip()
        return cleaned or None

    @field_validator("scopes")
    @classmethod
    def deduplicate_scopes(cls, value: list[APIKeyScope]) -> list[APIKeyScope]:
        return list(dict.fromkeys(value))

    @field_validator("expires_at")
    @classmethod
    def validate_expires_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "expires_at must include timezone information (for example, 'Z' or '+00:00')."
            )
        expires_utc = value.astimezone(timezone.utc)
        if expires_utc <= utc_now():
            raise ValueError("expires_at must be in the future.")
        return expires_utc


class APIKeyResponse(BaseModel):
    """Safe API key metadata returned without hashes or plaintext secrets."""

    model_config = ConfigDict(from_attributes=True)

    key_id: str
    name: str
    description: str | None = None
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    is_active: bool
    last_used_at: datetime | None = None
    created_by_key_id: str | None = None


class APIKeyCreatedResponse(APIKeyResponse):
    """Returned once upon key creation with the plaintext key included."""

    api_key: str = Field(
        description="Plaintext API key shown ONLY once. Store it securely immediately."
    )


class APIKeyListResponse(BaseModel):
    """Paginated list of API key metadata records."""

    items: list[APIKeyResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool
