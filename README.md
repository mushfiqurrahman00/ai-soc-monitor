# AI SOC Monitor

AI SOC Monitor is an AI-assisted Security Operations Center platform designed
to collect security events, detect suspicious activity, investigate alerts,
and help analysts respond safely. The first release targets Bangladesh SMEs
and is being built incrementally for a low-resource development laptop.

## Stage 4 status

This repository now includes:

- **Stage 1**: FastAPI skeleton, `SOC_` environment config, public `/health` endpoint, Swagger docs (`/docs`), Pytest setup, secret-safe `.gitignore`
- **Stage 2**: SQLite + SQLAlchemy 2.x database layer, `SecurityEvent` model, Pydantic v2 validation, filtered/paginated retrieval, status updates
- **Stage 3**: Salted-hash `X-API-Key` authentication with explicit scopes, local admin bootstrap CLI, API key management with soft revocation, append-only `audit_logs`, batch ingestion (max 100, savepoints), request body size limits, and standalone synthetic event generator
- **Stage 4**:
  - Declarative, data-only **YAML detection rules** (`detection-rules/rules.yaml`) loaded safely via `yaml.safe_load()` + Pydantic validation (8 rules covering brute force, SSH, RDP, suspicious PowerShell, port scan, privilege escalation, unusual outbound, and file integrity changes)
  - Deterministic **Rule-Based Detection Engine** (`backend/app/detection/`) with bounded sliding-window queries, entity grouping, and savepoint-safe fingerprint deduplication
  - `Alert` ORM model and many-to-many `alert_events` association table (no `raw_log` duplication)
  - Controlled post-commit detection triggering for both single and batch ingestion
  - Scoped **Alert & Rule Inspection APIs** (`/api/v1/alerts`, `/api/v1/detection/rules`) with `alerts:read` and `alerts:manage` scopes and audit-logged status updates

AI/LLM investigation, threat intelligence feeds, endpoint agents, Wazuh,
frontend UI, automated response, Docker, Redis, Celery, and PostgreSQL remain
deferred to later stages.

## Requirements

- Windows PowerShell
- Python 3.13 or compatible Python 3.11+
- Git

Run all commands below from:

```powershell
cd "C:\Users\mushf\Downloads\project for 2026"
```

## Setup

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

`.env` and `database/*.db` are ignored by Git and must never be committed.

## Environment variables

| Variable | Purpose | Default |
| --- | --- | --- |
| `SOC_APP_NAME` | API title shown in `/health` and `/docs` | `AI SOC Monitor API` |
| `SOC_ENVIRONMENT` | Runtime environment label | `development` |
| `SOC_DEBUG` | FastAPI debug flag (stack traces stay hidden) | `false` |
| `SOC_HOST` | Default bind host | `127.0.0.1` |
| `SOC_PORT` | Default settings port (use `8081` locally) | `8000` |
| `SOC_DATABASE_URL` | SQLAlchemy database URL | `sqlite:///./database/ai_soc_monitor.db` |
| `SOC_BOOTSTRAP_ADMIN_SECRET` | One-time secret (>= 16 chars) for `scripts/bootstrap_admin_key.py` | unset |
| `SOC_API_URL` | Target API base URL for `scripts/generate_security_events.py` | `http://127.0.0.1:8081` |
| `SOC_API_KEY` | API key (`events:write`) read by the synthetic generator | unset |

## Bootstrap the first administrator API key

No default API key is ever created automatically. Create your first admin key
locally before calling protected endpoints:

```powershell
# Generate a strong one-time bootstrap secret for this PowerShell session only
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:SOC_BOOTSTRAP_ADMIN_SECRET = [Convert]::ToBase64String($bytes)

# Run the local bootstrap script
.\.venv\Scripts\python.exe scripts\bootstrap_admin_key.py --name "initial-admin"

# Remove the bootstrap secret immediately afterwards
Remove-Item Env:SOC_BOOTSTRAP_ADMIN_SECRET
```

The plaintext key (`aisoc.<key_id>.<secret>`) is printed **once**. Only its
salted SHA-256 hash (`sha256$<salt>$<digest>`) is stored in SQLite. Store the
plaintext key in a password manager or your current shell session (`$env:SOC_API_KEY`).
The bootstrap script refuses to run once any active admin key exists.

## Run the API

Use port `8081` locally (port `8000` can hit Windows socket permission errors):

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8081 --reload
```

- Health check (public): <http://127.0.0.1:8081/health>
- Swagger UI (use **Authorize** -> `X-API-Key`): <http://127.0.0.1:8081/docs>

## API endpoints and scopes

| Method | Endpoint | Required scope | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | public | Service health check |
| `POST` | `/api/v1/events` | `events:write` | Ingest a single security event |
| `POST` | `/api/v1/events/batch` | `events:write` | Batch ingest up to 100 events (partial success) |
| `GET` | `/api/v1/events` | `events:read` | List events with filters and pagination |
| `GET` | `/api/v1/events/{event_id}` | `events:read` | Retrieve one event by `event_id` |
| `PATCH` | `/api/v1/events/{event_id}/status` | `events:status:write` | Update workflow status (separate from ingestion) |
| `POST` | `/api/v1/auth/api-keys` | `admin` | Create a scoped API key (returns plaintext once) |
| `GET` | `/api/v1/auth/api-keys` | `admin` | List API key metadata (no hashes/secrets) |
| `GET` | `/api/v1/auth/api-keys/{key_id}` | `admin` | Retrieve safe metadata for one key |
| `DELETE` | `/api/v1/auth/api-keys/{key_id}` | `admin` | Soft-revoke a key (blocks self-lockout / last admin) |
| `GET` | `/api/v1/audit-logs` | `admin` | Query append-only audit logs with filters & pagination |
| `GET` | `/api/v1/alerts` | `alerts:read` | List alerts with filters (`severity`, `status`, `rule_id`, `source_hostname`) and pagination |
| `GET` | `/api/v1/alerts/{alert_id}` | `alerts:read` | Get one alert with evidence and linked event references (no `raw_log`) |
| `PATCH` | `/api/v1/alerts/{alert_id}/status` | `alerts:manage` | Update alert triage status and write an audit log entry |
| `GET` | `/api/v1/detection/rules` | `alerts:read` | Inspect loaded detection rule metadata (no filesystem paths) |

`DELETE` is not exposed for security events or alerts, and write/modify/delete
methods are not exposed for audit logs.

## PowerShell examples

Set your admin key in the current session:

```powershell
$env:SOC_ADMIN_KEY = "<paste-your-admin-api-key>"
$adminHeaders = @{ "X-API-Key" = $env:SOC_ADMIN_KEY }
```

Create a dedicated ingestion-only key (`events:write` only — cannot read events
or change statuses):

```powershell
$keyBody = @{
    name        = "office-collector-01"
    description = "Ingestion-only key for synthetic/demo testing"
    scopes      = @("events:write")
} | ConvertTo-Json

$createdKey = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8081/api/v1/auth/api-keys" `
    -Headers $adminHeaders -ContentType "application/json" -Body $keyBody

$ingestHeaders = @{ "X-API-Key" = $createdKey.api_key }
```

Ingest a batch of events:

```powershell
$batchBody = @{
    events = @(
        @{
            event_id    = "EVT-DEMO-0001"
            timestamp   = "2026-12-19T14:30:00Z"
            source      = "Windows Endpoint"
            source_type = "endpoint"
            hostname    = "DESKTOP-001"
            event_type  = "failed_login"
            severity    = "medium"
            description = "Sample failed login event."
        }
    )
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8081/api/v1/events/batch" `
    -Headers $ingestHeaders -ContentType "application/json" -Body $batchBody
```

Query events, alerts, rules, and audit logs (with admin key):

```powershell
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/events?severity=medium&limit=20&offset=0" -Headers $adminHeaders
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/detection/rules" -Headers $adminHeaders
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/alerts?limit=20&offset=0" -Headers $adminHeaders
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:8081/api/v1/audit-logs?action=alert.created&limit=20" -Headers $adminHeaders
```

Revoke the ingestion key when done:

```powershell
Invoke-RestMethod -Method Delete -Uri "http://127.0.0.1:8081/api/v1/auth/api-keys/$($createdKey.key_id)" -Headers $adminHeaders
```

## Synthetic security event generator

Generate clearly labeled synthetic events covering 10 common SOC scenarios
(no attacks or commands are executed, and only documentation/private IPs are used):

```powershell
# Safe dry-run (no API key or running server required)
.\.venv\Scripts\python.exe scripts\generate_security_events.py --count 10 --dry-run

# Submit 20 synthetic events through the authenticated batch API
$env:SOC_API_URL = "http://127.0.0.1:8081"
$env:SOC_API_KEY = $createdKey.api_key
.\.venv\Scripts\python.exe scripts\generate_security_events.py --count 20
```

Optional flags: `--batch-size`, `--delay`, `--severity-weights`, `--seed`, `--single`.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Security limitations (Stage 3)

- Bind strictly to `127.0.0.1` for local development; TLS termination and a
  reverse proxy are required before exposing the API over a network.
- No rate limiting or brute-force lockout exists yet.
- Audit logs are append-only via the API, not cryptographically tamper-evident
  (direct SQLite file access could still alter rows).
- No human user accounts, MFA, RBAC roles, or password rotation exist yet.
- Logs remain untrusted data; never execute or interpret `raw_log` contents.
