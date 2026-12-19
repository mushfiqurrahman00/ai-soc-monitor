# Threat Intelligence Enrichment Layer

This directory documents the Stage 5 threat intelligence enrichment design implemented under `backend/app/threat_intelligence/`.

## What enrichment means

Threat intelligence enrichment adds structured reputation context (risk score, verdict, categories, and tags) for supported indicators extracted from alerts:

- IP addresses (`ip`, IPv4 and IPv6)
- Domain names (`domain`)
- File hashes (`md5`, `sha1`, `sha256`)

## Reputation score convention

`reputation_score` uses an integer **risk / maliciousness** scale from `0` to `100` (higher = riskier):

- `0`: clean / benign (or no signal when `verdict="unknown"`)
- `1–29`: clean / minimal observed risk
- `30–69`: suspicious / moderate risk (warrants analyst review)
- `70–100`: malicious / high risk

## Mock offline provider (`mock_local`)

By default, **all lookups stay 100% offline** using `MockThreatIntelProvider`. Every response sets `is_mock: true`, appends `"simulated"` and `"mock_data"` tags, and includes `simulated_notice`.

Curated simulated indicators use **only** RFC 5737/3849 documentation IPs, RFC 2606 `.example` domains, and repeated-character synthetic hashes:

| Type | Indicator | Simulated Verdict | Score |
| --- | --- | --- | --- |
| `ip` | `192.0.2.10` | `malicious` | `88` |
| `ip` | `192.0.2.99` | `malicious` | `82` |
| `ip` | `198.51.100.42` | `suspicious` | `58` |
| `ip` | `203.0.113.77` | `suspicious` | `45` |
| `ip` | `2001:db8::55` | `suspicious` | `52` |
| `ip` | private/loopback (e.g., `10.x`, `192.168.x`) | `clean` | `0` |
| `domain` | `malicious-sim.example` | `malicious` | `92` |
| `domain` | `suspicious-sim.example` | `suspicious` | `55` |
| `domain` | `clean-sim.example` | `clean` | `5` |
| `md5` / `sha1` / `sha256` | `"0"*32` / `"0"*40` / `"0"*64` | `clean` | `0` |
| `md5` / `sha1` / `sha256` | `"a"*32` / `"b"*40` / `"c"*64` | `suspicious` | `60`–`65` |
| `md5` / `sha1` / `sha256` | `"d"*32` / `"e"*40` / `"f"*64` | `malicious` | `94`–`96` |

Any other valid indicator returns `verdict="unknown"`, `reputation_score=0`, and tag `"no_signal"` — no real-world reputation claims are invented.

## SQLite caching

Results are stored in `indicator_enrichments` with a unique constraint on `(indicator, indicator_type, provider)` and configurable TTL (`SOC_THREAT_INTEL_CACHE_TTL_SECONDS`, default `3600`). Fresh entries serve `cached: true`; expired rows refresh in place without creating duplicates.

## Configuring optional external providers

External providers (`virustotal`, `abuseipdb`) are **disabled by default** and represented by `DisabledExternalProvider` placeholders requiring explicit opt-in (`SOC_THREAT_INTEL_EXTERNAL_ENABLED=true`) and environment-supplied keys (`SOC_VIRUSTOTAL_API_KEY`, `SOC_ABUSEIPDB_API_KEY`). No HTTP adapter is active in Stage 5, and users can never supply arbitrary provider URLs (preventing SSRF).

## Privacy & limitations

- `raw_log`, `description`, `username`, `hostname`, passwords, tokens, and unwhitelisted metadata keys are **never** inspected or sent to providers.
- Simulated mock outputs are for local development and testing only, never real incident decisions.
- Historical alerts are not auto-enriched at startup; trigger enrichment explicitly via `POST /api/v1/alerts/{alert_id}/enrich`.
