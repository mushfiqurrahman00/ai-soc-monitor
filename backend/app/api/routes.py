"""Initial API routes for the platform."""

from fastapi import APIRouter

from backend.app.core.config import get_settings

router = APIRouter()


@router.get("/health", summary="Check API health")
def health_check() -> dict[str, str]:
    """Return a small, non-sensitive service health response."""

    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.environment,
    }
