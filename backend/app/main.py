"""FastAPI application entry point."""

from fastapi import FastAPI

from backend.app.api.routes import router
from backend.app.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Backend API foundation for an AI-powered SOC monitoring platform.",
    debug=settings.debug,
)
app.include_router(router)
