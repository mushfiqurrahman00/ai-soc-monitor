# Architecture

## Scope

The platform uses a lightweight modular-monolith design tailored for an 8 GB RAM
Windows development laptop while preserving strict security and module
boundaries for later stages (detection rules, threat intelligence, AI
investigation, and dashboard UI).

## Request flow (Stages 1–4)

```text
Synthetic generator / future collectors          Admin CLI / Analyst client
            |                                                |
            +-----------------------+------------------------+
                                    v
              RequestSizeLimitMiddleware (10 MB batch / 1 MB default)
                                    |
                                    v
                     FastAPI API Layer (backend/app/api/)
        - Public:  GET /health, GET /docs
        - Auth:    X-API-Key -> salted SHA-256 + constant-time verify
                   + explicit scope check (401 uniform / 403 denied)
        - Routes:  /api/v1/events (+ /batch), /api/v1/auth/api-keys,
                   /api/v1/audit-logs, /api/v1/alerts, /api/v1/detection/rules
                                    |
                                    v
               Services & Detection Engine (detection/ + services/)
        - Pydantic v2 validation & size caps
        - Declarative YAML rules (yaml.safe_load + strict Pydantic validation)
        - Post-commit synchronous detection in an isolated DB session
        - Savepoint-safe alert deduplication via bucketed fingerprints
                                    |
                                    v
                 SQLAlchemy 2.x + SQLite (database/ai_soc_monitor.db)
        - security_events  (indexed, CHECK constraints, UTCDateTime)
        - alerts           (unique alert_id + fingerprint, CHECK constraints)
        - alert_events     (M2M join table; no raw_log duplication)
        - api_keys         (salted hashes only, soft revocation)
        - audit_logs       (append-only via API, indexed, CHECK outcome)
```

## Authentication design

- **Key format**: `aisoc.<key_id>.<secret>`, where `key_id` is `key_` + 16 hex
  characters (public indexed lookup identifier) and `secret` has 256 bits of
  CSPRNG entropy (`secrets.token_urlsafe(32)`).
- **Storage**: Only `sha256$<128-bit-salt>$<hex-digest>` is persisted in
  `api_keys.key_hash`. Verification uses `hmac.compare_digest` (with a dummy
  check when `key_id` is absent or malformed). Plaintext keys are returned once
  at creation and never stored or logged.
- **Scopes** (strict least privilege; no implicit escalation):
  - `events:write`: `POST /api/v1/events`, `POST /api/v1/events/batch`
  - `events:read`: `GET /api/v1/events`, `GET /api/v1/events/{event_id}`
  - `events:status:write`: `PATCH /api/v1/events/{event_id}/status`
  - `alerts:read`: `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, `GET /api/v1/detection/rules`
  - `alerts:manage`: `PATCH /api/v1/alerts/{alert_id}/status`
  - `admin`: `/api/v1/auth/api-keys` and `GET /api/v1/audit-logs`
- **Bootstrap**: No default key is created automatically. `scripts/bootstrap_admin_key.py`
  requires an environment-supplied `SOC_BOOTSTRAP_ADMIN_SECRET` (>= 16 chars)
  and refuses to run once any active admin key exists.
- **Revocation**: `DELETE /api/v1/auth/api-keys/{key_id}` sets `is_active=False`
  and `revoked_at=utc_now()` without deleting the row. Self-revocation and
  revoking the last active admin key are rejected with HTTP `409`.
- **Uniform errors**: Missing, malformed, unknown, wrong-secret, revoked,
  inactive, and expired keys all return HTTP `401` with the same generic
  detail string. Missing scopes return HTTP `403`.

## Audit logging design

- Stored in `audit_logs` with `audit_id`, UTC `timestamp`, `actor_type`,
  `actor_id`, `action`, `resource_type`, `resource_id`, `outcome` (`CHECK`
  constraint), direct peer `source_ip`, and structured `details`.
- Captures `auth.succeeded`, `auth.failed` (reason code only, never secrets),
  `auth.forbidden`, `api_key.bootstrapped`, `api_key.created`,
  `api_key.revoked`, `event.created`, `event.status_updated` (old/new status),
  and `event.batch_ingested` (counts only).
- Raw logs, API keys, and key hashes are never written into `audit_logs`.
- Append-only through the API: only `GET /api/v1/audit-logs` is exposed.

## Batch ingestion semantics

`POST /api/v1/events/batch` accepts up to 100 items and uses **partial-success**
semantics:

- Each item is validated independently with `SecurityEventCreate`.
- Each valid item executes inside its own SQLAlchemy savepoint
  (`db.begin_nested()`). Duplicate `event_id` violations (against existing DB
  rows or earlier items in the same batch) roll back only that savepoint.
- Valid items and one `event.batch_ingested` audit entry commit together in a
  single outer transaction.
- Every item returns an explicit `index`, safe `event_id`, `outcome`
  (`created`, `duplicate`, or `invalid`), and sanitized error message.

## Known security limitations

- Local development uses HTTP on `127.0.0.1`; TLS is required before network use.
- No rate limiting / IP throttling is implemented yet.
- Audit log immutability is enforced at the API layer, not via cryptographic
  hash chaining or external WORM storage.
- Direct peer IP (`request.client.host`) is recorded rather than proxy headers
  until a trusted reverse-proxy configuration exists.
- `scripts/generate_security_events.py` produces synthetic sample data only.

## Detection engine and deduplication (Stage 4)

- **Declarative rules (`detection-rules/rules.yaml`)**: Loaded safely with
  `yaml.safe_load()` and validated individually with Pydantic (`DetectionRule`).
  Invalid rules are logged safely and skipped without crashing startup. No
  `eval()`, `exec()`, or arbitrary code execution is ever permitted.
- **Triggering**: After `POST /api/v1/events` or `POST /api/v1/events/batch`
  commits durably, `safe_run_detection_after_commit()` executes synchronously
  in a **separate short-lived SQLAlchemy session**. Detection errors are logged
  by exception class only and never roll back or corrupt ingested events.
  (Synchronous post-commit execution avoids SQLite thread-lock issues and
  background-queue memory overhead on 8 GB RAM; high-throughput deployments can
  replace this hook with a queue later.)
- **Deduplication**:
  - `group_hash = sha256({"rule_id": rule_id, "group": normalized_group_values})[:24]`.
  - Window lookup reuses an active alert (`new` or `investigating`) matching the
    same `rule_id` and `group_hash` within `[timestamp - window, timestamp + window]`.
  - New alerts use a unique DB-enforced `fingerprint = fp:<rule_id>:<group_hash>:<epoch_bucket>`,
    protected by savepoint `IntegrityError` recovery against concurrent inserts.
  - `occurrence_count` is derived from distinct rows in `alert_events` so
    re-evaluating events is strictly idempotent.

## Next recommended stage

Stage 5 should add threat-intelligence enrichment abstractions (in
`threat-intelligence/`) and alert context enrichment using pluggable, mocked or
API-key-configured feeds before AI investigation in Stage 6.
