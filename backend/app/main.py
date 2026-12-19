"""FastAPI application entry point."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.alerts import alerts_router, detection_router
from backend.app.api.audit import router as audit_router
from backend.app.api.auth import router as auth_router
from backend.app.api.events import router as events_router
from backend.app.api.routes import router as health_router
from backend.app.api.threat_intel import alert_enrichment_router, threat_intel_router
from backend.app.core.config import get_settings
from backend.app.db.session import dispose_engine, init_db
from backend.app.detection.registry import get_rule_registry

logger = logging.getLogger(__name__)

_DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024


class _BodyTooLargeError(Exception):
    """Internal signal raised when a streamed request body exceeds its limit."""


class RequestSizeLimitMiddleware:
    """Reject excessively large HTTP request bodies before loading them into RAM."""

    def __init__(self, app: Any, *, max_batch_bytes: int, default_max_bytes: int) -> None:
        self.app = app
        self.max_batch_bytes = max_batch_bytes
        self.default_max_bytes = default_max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "").rstrip("/")
        max_bytes = self.max_batch_bytes if path == "/api/v1/events/batch" else self.default_max_bytes

        headers = dict(scope.get("headers", ()))
        raw_content_length = headers.get(b"content-length")
        if raw_content_length is not None:
            try:
                content_length = int(raw_content_length.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                await self._send_error(send, status.HTTP_400_BAD_REQUEST, "Invalid Content-Length header.")
                return
            if content_length < 0:
                await self._send_error(send, status.HTTP_400_BAD_REQUEST, "Invalid Content-Length header.")
                return
            if content_length > max_bytes:
                await self._send_error(
                    send,
                    status.HTTP_413_CONTENT_TOO_LARGE,
                    "Request body exceeds the maximum allowed size.",
                )
                return

        received_bytes = 0
        response_started = False

        async def _limited_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > max_bytes:
                    raise _BodyTooLargeError
            return message

        async def _tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _tracking_send)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_error(
                    send,
                    status.HTTP_413_CONTENT_TOO_LARGE,
                    "Request body exceeds the maximum allowed size.",
                )

    @staticmethod
    async def _send_error(send: Any, status_code: int, detail: str) -> None:
        response = JSONResponse(status_code=status_code, content={"detail": detail})
        await response(
            {"type": "http"},
            lambda: None,
            send,
        )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database tables, load detection rules, and release connections."""

    init_db()
    get_rule_registry()
    try:
        yield
    finally:
        dispose_engine()


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.5.0",
    description=(
        "Backend API for an AI-powered SOC monitoring platform. "
        "Provides health monitoring, scoped API key authentication, "
        "append-only audit logging, single and batch security event ingestion, "
        "rule-based threat detection, alert triage, and threat intelligence enrichment."
    ),
    debug=settings.debug,
    lifespan=lifespan,
)

app.add_middleware(
    RequestSizeLimitMiddleware,
    max_batch_bytes=settings.max_request_body_bytes,
    default_max_bytes=_DEFAULT_MAX_BODY_BYTES,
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
app.include_router(auth_router)
app.include_router(audit_router)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(alert_enrichment_router)
app.include_router(detection_router)
app.include_router(threat_intel_router)
