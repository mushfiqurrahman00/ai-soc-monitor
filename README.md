# AI SOC Monitor

AI SOC Monitor is an AI-assisted Security Operations Center platform designed
to collect security events, detect suspicious activity, investigate alerts,
and help analysts respond safely. The first release targets Bangladesh SMEs
and is being built incrementally for a low-resource development laptop.

## Stage 2 status

This repository now includes:

- FastAPI backend with health monitoring (`/health`) and Swagger docs (`/docs`)
- Environment-based configuration with the `SOC_` prefix
- SQLite database integration using SQLAlchemy 2.x
- `SecurityEvent` ORM model with indexes, unique `event_id`, UTC timestamps,
  severity/status check constraints, and JSON `metadata`
- Pydantic v2 request and response validation schemas
- Security event ingestion, retrieval, filtering, pagination, and status-update API
- Automated Pytest suite covering Stage 1 health, database behavior, and API endpoints
- Git and secret-safe ignore rules (local SQLite files are excluded from Git)

Docker, Redis, PostgreSQL, Alembic migrations, authentication, endpoint agents,
detection rules, threat intelligence feeds, AI investigation, and automated
response are intentionally deferred to later stages.

## Requirements

- Windows PowerShell
- Python 3.13 or compatible Python 3.11+
- Git

All commands below run from:

```powershell
cd "C:\Users\mushf\Downloads\project for 2026"
```

## Setup

Activate the virtual environment and install the lightweight Python
dependencies:

```powershell
& .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, run the executables directly instead:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create a local environment file when you need to override defaults:

```powershell
Copy-Item .env.example .env
```

The `.env` file is ignored by Git and must not contain values intended for
source control.

## Database setup and initialization

- SQLAlchemy 2.x connects to SQLite using `SOC_DATABASE_URL` (default:
  `sqlite:///./database/ai_soc_monitor.db`).
- Relative SQLite paths are resolved against the project root directory so the
  app works regardless of the working directory from which it is launched.
- During application startup (FastAPI lifespan), `init_db()` ensures the
  `database/` directory exists and calls `Base.metadata.create_all()` safely.
  Existing tables are preserved and not duplicated.
- The local SQLite database file (`*.db`) and journal/WAL sidecar files are
  excluded from Git via `.gitignore`.
- Automated tests always use isolated temporary SQLite databases under
  Pytest's `tmp_path` so development data is never modified.

Alembic migrations are deferred until the schema evolves beyond initial
development tables.

## Run the API

Use port `8081` for local development (port `8000` can trigger a Windows socket
permission error on some machines):

```powershell
& .\.venv\Scripts\Activate.ps1
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8081 --reload
```

Or without activating the venv:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8081 --reload
```

Useful URLs:

- Health check: <http://127.0.0.1:8081/health>
- Swagger UI: <http://127.0.0.1:8081/docs>

## API endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Return service health metadata |
| `POST` | `/api/v1/events` | Validate and store a new security event (`201`, or `409` on duplicate `event_id`) |
| `GET` | `/api/v1/events` | List events with pagination (`limit`, `offset`) and filters (`severity`, `event_type`, `hostname`, `status`) |
| `GET` | `/api/v1/events/{event_id}` | Retrieve one security event by `event_id` (`404` if missing) |
| `PATCH` | `/api/v1/events/{event_id}/status` | Update event workflow status (`new`, `investigating`, `resolved`, `false_positive`) |

Event deletion is intentionally not supported so audit records are preserved.

### Example requests (PowerShell)

Ingest a security event:

```powershell
$body = @{
    event_id       = "EVT-2026-0001"
    timestamp      = "2026-12-19T14:30:00Z"
    source         = "Windows Endpoint"
    source_type    = "endpoint"
    hostname       = "DESKTOP-001"
    source_ip      = "192.168.1.10"
    destination_ip = "8.8.8.8"
    username       = "admin"
    event_type     = "failed_login"
    severity       = "medium"
    description    = "Multiple failed login attempts detected."
    raw_log        = "Example raw security log message"
    metadata       = @{
        failed_attempts       = 5
        authentication_method = "password"
    }
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8081/api/v1/events" -ContentType "application/json" -Body $body
```

List and filter events:

```powershell
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/events?severity=medium&limit=20&offset=0"
```

Retrieve one event:

```powershell
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/events/EVT-2026-0001"
```

Update event status:

```powershell
$statusBody = @{ status = "investigating" } | ConvertTo-Json
Invoke-RestMethod -Method Patch -Uri "http://127.0.0.1:8081/api/v1/events/EVT-2026-0001/status" -ContentType "application/json" -Body $statusBody
```

## Run tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

## Project layout

```text
backend/
  app/
    api/              FastAPI route modules (health and security events)
    core/             Environment-backed application configuration
    db/               SQLAlchemy base, engine, session, and init helpers
    models/           SQLAlchemy ORM models (SecurityEvent)
    schemas/          Pydantic v2 validation and response schemas
    main.py           FastAPI entry point, lifespan, and error handlers
  tests/              Pytest tests for health, database, and events API
database/             Local SQLite database created automatically (gitignored)
detection-rules/      Versioned detection rules (future stage)
ai-engine/            AI investigation services (future stage)
threat-intelligence/  Enrichment integrations (future stage)
config/               Deployment and configuration assets
documentation/        Architecture and project documentation
scripts/              Developer and operational scripts
testing/              Cross-component test assets
```

## Security direction

Collected logs are treated strictly as untrusted data and are never executed
or interpreted as instructions. API inputs are validated with Pydantic v2,
queries use parameterized SQLAlchemy ORM statements, field sizes are capped,
internal database identifiers and stack traces are not exposed in responses,
and event deletion is disabled. Later stages will add authentication,
role-based access control, audit logging, secret management, and explicit human
approval for response actions.
