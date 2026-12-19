# Architecture

## Scope

The platform follows a modular-monolith architecture to keep local development
lightweight on an 8 GB RAM laptop while maintaining clear module boundaries for
future ingestion, detection, threat intelligence, AI investigation, incident
management, and response automation stages.

## Components

```text
Event sources / future endpoint collectors
                    |
                    v
FastAPI API Layer (backend/app/api/)
  - GET   /health
  - POST  /api/v1/events
  - GET   /api/v1/events
  - GET   /api/v1/events/{event_id}
  - PATCH /api/v1/events/{event_id}/status
                    |
                    v
Pydantic v2 Validation & Normalization (backend/app/schemas/)
  - SecurityEventCreate
  - SecurityEventStatusUpdate
  - SecurityEventResponse
  - SecurityEventListResponse
                    |
                    v
SQLAlchemy 2.x Data Layer (backend/app/db/ + backend/app/models/)
  - Shared engine & managed per-request sessions
  - SecurityEvent ORM model (indexes + CHECK constraints + UTC timestamps)
                    |
                    v
SQLite Database (database/ai_soc_monitor.db, gitignored)
                    |
                    +--> Detection engine (future stage)
                    |
                    +--> Threat intelligence providers (future stage)
                    |
                    +--> AI investigation service (future stage)
                    |
                    v
SOC dashboard (future stage)
```

## Current implementation (Stages 1 & 2)

- **Configuration (`backend/app/core/config.py`)**: Loads settings from `.env`
  and host environment variables using the `SOC_` prefix, including
  `SOC_DATABASE_URL` (default `sqlite:///./database/ai_soc_monitor.db`).
  Resolves `PROJECT_ROOT` from the module path so relative paths work from any
  working directory.
- **Database layer (`backend/app/db/`)**:
  - `base.py` defines the SQLAlchemy 2.x `DeclarativeBase`.
  - `session.py` resolves relative SQLite URLs using SQLAlchemy `URL` objects
    (safe for Windows paths with spaces), configures `check_same_thread=False`,
    enables `PRAGMA foreign_keys=ON` for SQLite connections, reuses one engine
    per process, closes every session in `get_db()`, and exposes `init_db()`
    (invoked inside FastAPI's `lifespan` hook).
- **ORM model (`backend/app/models/security_event.py`)**:
  - Defines `SecurityEvent` mapped to the `security_events` table.
  - Uses `event_id` with a unique index, plus indexes on `timestamp`,
    `severity`, `event_type`, `hostname`, and `status`.
  - Maps the Python attribute `event_metadata` to the JSON column `metadata`
    to avoid colliding with SQLAlchemy's reserved `Base.metadata`.
  - Uses a `UTCDateTime` `TypeDecorator` so timestamps loaded from SQLite remain
    timezone-aware UTC values.
  - Enforces allowed `severity` and `status` values with SQL `CHECK`
    constraints in addition to API-level validation.
- **Schemas (`backend/app/schemas/security_event.py`)**:
  - Validates IPv4/IPv6 addresses, timezone-aware timestamps (normalized to
    UTC), non-empty identifiers and types, allowed lowercase enum values,
    payload size limits (`description`, `raw_log`, `metadata`), and rejects
    unexpected fields (`extra="forbid"`).
  - Omits the internal auto-increment integer `id` from API responses.
- **API routes (`backend/app/api/`)**:
  - `routes.py` preserves the Stage 1 `/health` endpoint.
  - `events.py` implements ingestion (`POST`), database-level filtered and
    paginated listing (`GET`), single-event lookup (`GET`), and status updates
    (`PATCH`). Deletion is intentionally omitted to protect audit history.
- **Error handling (`backend/app/main.py`)**:
  - Global handlers catch `SQLAlchemyError` and unhandled exceptions so clients
    never receive stack traces, SQL text, or local filesystem paths.

## Technology decisions

- FastAPI provides typed HTTP validation and OpenAPI documentation (`/docs`).
- Pydantic Settings loads environment configuration with the `SOC_` prefix.
- SQLAlchemy 2.x + SQLite provide zero-daemon local storage now while keeping
  the ORM portable to PostgreSQL later.
- `Base.metadata.create_all()` initializes tables in Stage 2; Alembic
  migrations are deferred until schema evolution requires versioned changes.
- Cloud AI APIs will be accessed through a provider abstraction later; local
  LLMs are deferred due to the 8 GB RAM constraint.

## Security boundaries

- Logs and endpoint payloads are untrusted input and stored strictly as data.
- Parameterized SQLAlchemy ORM queries prevent SQL injection.
- Payload caps reduce memory/storage exhaustion risk on low-resource hardware.
- Secrets belong in `.env` (gitignored) and never in source control.
- Authentication and authorization will be added before exposing the platform
  beyond local development.
- Response automation and direct OS command execution are not implemented.

## Next recommended stage

Stage 3 should introduce authentication/API keys for log ingestion, structured
audit logging for analyst actions, and safe ingestion helpers (such as batch
event ingestion or a lightweight synthetic log simulator) once approved.
