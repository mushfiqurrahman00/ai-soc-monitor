# AI SOC Monitor

AI SOC Monitor is an AI-assisted Security Operations Center platform designed
to collect security events, detect suspicious activity, investigate alerts,
and help analysts respond safely. The first release targets Bangladesh SMEs
and is being built incrementally for a low-resource development laptop.

## Stage 1 status

This repository currently contains the development foundation:

- FastAPI backend skeleton
- Environment-based configuration
- Basic `/health` endpoint
- Pytest test setup
- Git and secret-safe ignore rules
- Initial architecture documentation

Frontend development, databases beyond the standard-library SQLite option,
Docker, Redis, PostgreSQL, and local AI models are intentionally deferred.

## Requirements

- Windows PowerShell
- Python 3.13 or compatible Python 3.11+
- Git

All commands below run from:

```powershell
cd "C:\Users\mushf\Downloads\project for 2026"
```

## Setup

Create or activate the virtual environment and install the lightweight Python
dependencies:

```powershell
& .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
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

## Run the API

```powershell
& .\.venv\Scripts\Activate.ps1
python -m uvicorn backend.app.main:app --reload
```

Open the health endpoint at <http://127.0.0.1:8000/health> and the generated
API documentation at <http://127.0.0.1:8000/docs>.

## Run tests

```powershell
& .\.venv\Scripts\Activate.ps1
python -m pytest
```

## Project layout

```text
backend/              FastAPI application and backend tests
detection-rules/      Versioned detection rules, added in Stage 4
ai-engine/            AI investigation services, added in Stage 6
threat-intelligence/  Enrichment integrations, added in Stage 5
database/             Database assets and migrations, added in Stage 2
config/               Deployment and configuration assets
documentation/        Architecture and project documentation
scripts/              Developer and operational scripts
testing/              Cross-component test assets
```

## Security direction

Collected logs will be treated as untrusted input. Later stages will add
authentication, role-based access control, audit logging, input validation,
secret management, and explicit human approval for response actions. The AI
layer will not be allowed to execute operating-system commands directly.
