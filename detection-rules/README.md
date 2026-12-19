# Detection Rules

This directory holds declarative, data-only detection rules loaded by
`backend/app/detection/rule_loader.py` using `yaml.safe_load()` and strict
Pydantic validation.

## Safety guarantees

- Rules are pure data, never executable Python, shell, or PowerShell code.
- `eval()` and `exec()` are never used anywhere in the detection engine.
- Malformed or invalid rules are logged safely and skipped without crashing the API.
- Raw log fields from events are never executed or copied into alert records.

## Supported detection types

| `detection_type` | Behavior |
| --- | --- |
| `single_event` | Triggers when a single matching event arrives; repeated matches for the same entity within `time_window_seconds` deduplicate into the active alert. |
| `event_threshold` | Triggers when at least `threshold` matching events occur for the same `group_by` entity inside a sliding `time_window_seconds` window. |
| `distinct_field_threshold` | Triggers when at least `threshold` distinct values appear for a whitelisted port field (e.g., `metadata.destination_port`, `metadata.destination_ports`, or summary `metadata.distinct_ports`) within `time_window_seconds`. |

## Included Stage 4 rules (`rules.yaml`)

- `SOC-AUTH-001` — Brute Force Login (`failed_login`, >= 5 in 5m by `hostname` + `username`, `high`)
- `SOC-SSH-001` — SSH Authentication Attack (`ssh_auth_failure`, >= 5 in 5m by `hostname` + `source_ip`, `high`)
- `SOC-RDP-001` — RDP Login Attack (`rdp_login_failure`, >= 5 in 5m by `hostname` + `source_ip`, `high`)
- `SOC-EXEC-001` — Suspicious PowerShell (`suspicious_powershell`, single event, `high`)
- `SOC-NET-001` — Port Scan Detection (`port_scan`, >= 10 distinct ports in 5m by `source_ip`, `medium`)
- `SOC-PRIV-001` — Privilege Escalation (`privilege_escalation`, single event, `critical`)
- `SOC-NET-002` — Suspicious Outbound Connection (`unusual_outbound_connection`, single event, `medium`)
- `SOC-FIM-001` — File Integrity Change (`file_integrity_change`, single event, `medium`)
