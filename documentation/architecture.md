# Initial Architecture

## Scope

Stage 1 establishes a modular-monolith foundation. It keeps the local system
lightweight while preserving clear boundaries for later ingestion, detection,
threat intelligence, AI investigation, incident management, and response
automation modules.

## Components

```text
Endpoint collectors (future)
            |
            v
FastAPI ingestion and management API
            |
            v
Validation and normalization (Stage 2)
            |
            v
SQLite during development (Stage 2)
            |
            +--> Detection engine (Stage 4)
            |
            +--> Threat intelligence providers (Stage 5)
            |
            +--> AI investigation service (Stage 6)
            |
            v
React SOC dashboard (later stage)
```

## Current implementation

The current API has a small FastAPI application, a settings object loaded from
environment variables, and a non-sensitive health endpoint. The settings use
the `SOC_` prefix so unrelated host variables are not accidentally consumed.

## Technology decisions

- FastAPI provides typed HTTP validation and OpenAPI documentation.
- Pydantic Settings loads configuration from environment variables.
- SQLite will be used first because it has no separate service process.
- SQLAlchemy and Alembic will be introduced with the database stage so the
  data layer can migrate to PostgreSQL later.
- Cloud AI APIs will be accessed through a provider abstraction. Local models
  are deferred because the development machine has 8 GB RAM.
- A modular monolith avoids the memory overhead of multiple local services.

## Security boundaries

- Logs and endpoint data are untrusted input.
- Secrets are supplied through environment configuration and excluded from Git.
- Authentication and authorization will protect security data before the
  platform is used beyond local development.
- AI output will be treated as advisory data and validated before storage or
  presentation.
- Response automation will require explicit human approval.

## Next approved stage

Stage 2 will add the database foundation, normalized event model, ingestion
endpoint, and initial audit records after explicit approval.
