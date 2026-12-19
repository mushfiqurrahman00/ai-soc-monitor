"""FastAPI application entry point."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.events import router as events_router
from backend.app.api.routes import router as health_router
from backend.app.core.config import get_settings
from backend.app.db.session import dispose_engine, init_db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database tables at startup and release connections at shutdown."""

    init_db()
    try:
        yield
    finally:
        dispose_engine()


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.2.0",
    description=(
        "Backend API for an AI-powered SOC monitoring platform. "
        "Provides health monitoring, SQLite-backed security event ingestion, "
        "filtered retrieval, and event status tracking."
    ),
    debug=settings.debug,
    lifespan=lifespan,
)


@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_exception_handler(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """Return a generic error response without leaking SQL details or paths."""

    logger.error("Database error handled: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "A database error occurred."},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Prevent internal stack traces from being returned to API clients."""

    logger.error("Unhandled server error: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


app.include_router(health_router)
app.include_router(events_router)
