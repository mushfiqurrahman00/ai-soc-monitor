"""Standalone synthetic security event generator for local SOC testing.

Generates clearly labeled synthetic events covering 10 common SOC scenarios.
No real attacks, network scans, PowerShell commands, or shell commands are ever
executed. Sample IP addresses come from documentation/private ranges only.

Environment variables:
    SOC_API_URL  Base URL of the API (default: http://127.0.0.1:8081)
    SOC_API_KEY  API key with events:write scope (not required for --dry-run)
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

SEVERITIES: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")
DEFAULT_SEVERITY_WEIGHTS: dict[str, float] = {
    "informational": 1.0,
    "low": 3.0,
    "medium": 3.0,
    "high": 2.0,
    "critical": 1.0,
}

MAX_COUNT = 1000
MAX_BATCH_SIZE = 100

SAMPLE_INTERNAL_IPS = ("10.10.1.15", "10.10.2.24", "192.168.10.12", "192.168.10.45")
SAMPLE_EXTERNAL_IPS = ("192.0.2.10", "198.51.100.42", "203.0.113.77", "2001:db8::55")
SAMPLE_USERS = ("analyst_demo", "finance_user", "backup_svc", "admin_demo", "helpdesk_01")

# Each template strictly contains harmless, clearly labeled synthetic text.
SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "event_type": "failed_login",
        "source_type": "endpoint",
        "hostname": "SYNTH-WIN-01",
        "description": "[SYNTHETIC] Multiple failed login attempts simulated on endpoint.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] EventID=4625 Status=0xC000006D User={user} Attempts={attempts}",
        "default_severity": "medium",
        "meta": {"failed_attempts": 5, "authentication_method": "password"},
    },
    {
        "event_type": "successful_login",
        "source_type": "endpoint",
        "hostname": "SYNTH-WIN-02",
        "description": "[SYNTHETIC] Successful interactive sign-in simulated.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] EventID=4624 LogonType=2 User={user}",
        "default_severity": "informational",
        "meta": {"logon_type": "interactive", "mfa_used": True},
    },
    {
        "event_type": "suspicious_powershell",
        "source_type": "endpoint",
        "hostname": "SYNTH-WIN-03",
        "description": "[SYNTHETIC] Simulated suspicious PowerShell script-block indicator (not executed).",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] EventID=4104 PlaceholderCommand=Write-Output 'synthetic-test-only'",
        "default_severity": "high",
        "meta": {"indicator": "encoded_flag_placeholder", "executed": False},
    },
    {
        "event_type": "ssh_auth_failure",
        "source_type": "server",
        "hostname": "SYNTH-LIN-01",
        "description": "[SYNTHETIC] Simulated SSH authentication failure on Linux server.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] sshd: Failed password for {user} from {src_ip} port 2222 ssh2",
        "default_severity": "medium",
        "meta": {"service": "sshd", "port": 22},
    },
    {
        "event_type": "rdp_login_failure",
        "source_type": "server",
        "hostname": "SYNTH-DC-01",
        "description": "[SYNTHETIC] Simulated RDP login failure against domain server.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] RDP LogonType=10 Failure for {user} from {src_ip}",
        "default_severity": "high",
        "meta": {"logon_type": "remote_interactive", "port": 3389},
    },
    {
        "event_type": "port_scan",
        "source_type": "network",
        "hostname": "SYNTH-FW-01",
        "description": "[SYNTHETIC] Simulated multi-port probe detected by sample firewall.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] FW-ALERT src={src_ip} dst={dst_ip} distinct_ports=24",
        "default_severity": "medium",
        "meta": {"distinct_ports": 24, "protocol": "tcp"},
    },
    {
        "event_type": "unusual_outbound_connection",
        "source_type": "network",
        "hostname": "SYNTH-FW-01",
        "description": "[SYNTHETIC] Simulated unusual outbound connection to documentation IP.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] OUTBOUND src={src_ip} dst={dst_ip} port=8443 bytes=20480",
        "default_severity": "low",
        "meta": {"destination_port": 8443, "bytes_sent": 20480},
    },
    {
        "event_type": "account_lockout",
        "source_type": "endpoint",
        "hostname": "SYNTH-DC-01",
        "description": "[SYNTHETIC] Simulated account lockout after repeated sign-in failures.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] EventID=4740 AccountLocked={user}",
        "default_severity": "medium",
        "meta": {"lockout_duration_minutes": 15},
    },
    {
        "event_type": "privilege_escalation",
        "source_type": "server",
        "hostname": "SYNTH-LIN-01",
        "description": "[SYNTHETIC] Simulated unexpected privilege escalation alert.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] sudo-audit: elevated session requested by {user}",
        "default_severity": "critical",
        "meta": {"target_role": "administrator_placeholder"},
    },
    {
        "event_type": "file_integrity_change",
        "source_type": "server",
        "hostname": "SYNTH-WEB-01",
        "description": "[SYNTHETIC] Simulated integrity checksum change on sample config file.",
        "raw_log": "[SYNTHETIC SAMPLE DATA - NOT A REAL ATTACK] FIM path=/etc/example_app.conf change=hash_mismatch",
        "default_severity": "high",
        "meta": {"monitored_path": "/etc/example_app.conf", "change_type": "modified"},
    },
)


def parse_severity_weights(raw_weights: str | None) -> dict[str, float]:
    """Parse a comma-separated severity weight string (e.g. 'low=2,high=5')."""

    if not raw_weights:
        return dict(DEFAULT_SEVERITY_WEIGHTS)

    weights = {severity: 0.0 for severity in SEVERITIES}
    for part in raw_weights.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"Invalid severity weight entry '{item}'. Expected name=weight.")
        name, raw_val = item.split("=", 1)
        severity = name.strip().lower()
        if severity not in weights:
            raise ValueError(
                f"Unknown severity '{severity}'. Allowed values: {', '.join(SEVERITIES)}."
            )
        try:
            weight = float(raw_val.strip())
        except ValueError as exc:
            raise ValueError(f"Weight for '{severity}' must be a number.") from exc
        if weight < 0:
            raise ValueError(f"Weight for '{severity}' must be non-negative.")
        weights[severity] = weight

    if sum(weights.values()) <= 0:
        raise ValueError("At least one severity weight must be greater than zero.")
    return weights


def validate_api_url(api_url: str) -> str:
    """Ensure the configured API base URL uses http:// or https://."""

    cleaned = api_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("SOC_API_URL must be a valid http:// or https:// URL.")
    return cleaned


def generate_events(
    count: int,
    *,
    severity_weights: dict[str, float] | None = None,
    seed: int | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Build ``count`` synthetic security event dictionaries."""

    if count < 1 or count > MAX_COUNT:
        raise ValueError(f"count must be between 1 and {MAX_COUNT}.")

    weights_map = severity_weights or DEFAULT_SEVERITY_WEIGHTS
    weight_values = [weights_map.get(sev, 0.0) for sev in SEVERITIES]
    if sum(weight_values) <= 0:
        raise ValueError("At least one severity weight must be greater than zero.")

    rng = random.Random(seed)
    base_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    date_tag = base_time.strftime("%Y%m%d")

    events: list[dict[str, Any]] = []
    for idx in range(count):
        scenario = SCENARIOS[idx % len(SCENARIOS)] if seed is None and idx < len(SCENARIOS) else rng.choice(SCENARIOS)
        severity = rng.choices(SEVERITIES, weights=weight_values, k=1)[0]
        user = rng.choice(SAMPLE_USERS)
        src_ip = rng.choice(SAMPLE_EXTERNAL_IPS if scenario["source_type"] in ("network", "server") else SAMPLE_INTERNAL_IPS)
        dst_ip = rng.choice(SAMPLE_INTERNAL_IPS if src_ip in SAMPLE_EXTERNAL_IPS else SAMPLE_EXTERNAL_IPS)
        occurred_at = base_time - timedelta(seconds=(count - idx) * rng.randint(5, 45))
        token = uuid.uuid4().hex[:8] if seed is None else f"{rng.getrandbits(32):08x}"

        metadata = dict(scenario["meta"])
        metadata["synthetic"] = True
        metadata["scenario"] = scenario["event_type"]
        metadata["generator_version"] = "stage3"

        events.append(
            {
                "event_id": f"SYNTH-{date_tag}-{token}",
                "timestamp": occurred_at.isoformat().replace("+00:00", "Z"),
                "source": "Synthetic Event Generator",
                "source_type": scenario["source_type"],
                "hostname": scenario["hostname"],
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "username": user,
                "event_type": scenario["event_type"],
                "severity": severity,
                "description": scenario["description"],
                "raw_log": scenario["raw_log"].format(
                    user=user,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    attempts=rng.randint(3, 12),
                ),
                "metadata": metadata,
            }
        )
    return events


def _post_json(
    url: str,
    api_key: str,
    payload: dict[str, Any],
    *,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url=url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw_body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw_body) if raw_body else {}
            return int(response.status), parsed
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            err_json = json.loads(raw_err) if raw_err else {}
        except json.JSONDecodeError:
            err_json = {"detail": "Non-JSON error response from server."}
        return int(exc.code), err_json


def submit_events(
    events: list[dict[str, Any]],
    *,
    api_url: str,
    api_key: str,
    batch_size: int = 20,
    delay_seconds: float = 0.05,
    single: bool = False,
) -> dict[str, int]:
    """Submit synthetic events via the authenticated API without logging secrets."""

    base_url = validate_api_url(api_url)
    summary = {"submitted": len(events), "created": 0, "duplicates": 0, "failed": 0}

    if single:
        endpoint = f"{base_url}/api/v1/events"
        for idx, event in enumerate(events):
            try:
                status_code, _body = _post_json(endpoint, api_key, event)
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                summary["failed"] += 1
                print(f"Network/client error sending event {idx + 1}: {type(exc).__name__}", file=sys.stderr)
                continue

            if status_code == 201:
                summary["created"] += 1
            elif status_code == 409:
                summary["duplicates"] += 1
            else:
                summary["failed"] += 1
                print(f"Event {idx + 1} rejected with HTTP {status_code}.", file=sys.stderr)

            if delay_seconds > 0 and idx + 1 < len(events):
                time.sleep(delay_seconds)
        return summary

    endpoint = f"{base_url}/api/v1/events/batch"
    for start in range(0, len(events), batch_size):
        chunk = events[start : start + batch_size]
        try:
            status_code, body = _post_json(endpoint, api_key, {"events": chunk})
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            summary["failed"] += len(chunk)
            print(f"Network/client error sending batch starting at {start}: {type(exc).__name__}", file=sys.stderr)
            continue

        if status_code == 200:
            summary["created"] += int(body.get("created", 0))
            summary["duplicates"] += int(body.get("duplicates", 0))
            summary["failed"] += int(body.get("invalid", 0))
        else:
            summary["failed"] += len(chunk)
            print(f"Batch starting at {start} rejected with HTTP {status_code}.", file=sys.stderr)

        if delay_seconds > 0 and start + batch_size < len(events):
            time.sleep(delay_seconds)

    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate clearly labeled synthetic security events for AI SOC Monitor."
    )
    parser.add_argument("--count", type=int, default=10, help="Number of events to generate (1-1000).")
    parser.add_argument(
        "--batch-size",
        type=int,
        default=20,
        help="Events per POST /api/v1/events/batch request (1-100).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.05,
        help="Delay in seconds between requests (default: 0.05).",
    )
    parser.add_argument(
        "--severity-weights",
        default=None,
        help="Optional weights, e.g. 'informational=1,low=3,medium=3,high=2,critical=1'.",
    )
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducibility.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print synthetic events locally without sending any HTTP requests.",
    )
    parser.add_argument(
        "--single",
        action="store_true",
        help="Send events one by one to POST /api/v1/events instead of batching.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.batch_size < 1 or args.batch_size > MAX_BATCH_SIZE:
        print(f"ERROR: --batch-size must be between 1 and {MAX_BATCH_SIZE}.", file=sys.stderr)
        return 1
    if args.delay < 0:
        print("ERROR: --delay must be non-negative.", file=sys.stderr)
        return 1

    try:
        weights = parse_severity_weights(args.severity_weights)
        events = generate_events(args.count, severity_weights=weights, seed=args.seed)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"Dry-run mode: generated {len(events)} synthetic event(s); no HTTP requests sent.")
        print(json.dumps(events, indent=2))
        return 0

    api_url = os.environ.get("SOC_API_URL", "http://127.0.0.1:8081")
    api_key = os.environ.get("SOC_API_KEY", "").strip()
    if not api_key:
        print("ERROR: SOC_API_KEY environment variable is required unless --dry-run is set.", file=sys.stderr)
        return 1

    try:
        summary = submit_events(
            events,
            api_url=api_url,
            api_key=api_key,
            batch_size=args.batch_size,
            delay_seconds=args.delay,
            single=args.single,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        "Synthetic ingestion complete: "
        f"submitted={summary['submitted']}, "
        f"created={summary['created']}, "
        f"duplicates={summary['duplicates']}, "
        f"failed={summary['failed']}"
    )
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
