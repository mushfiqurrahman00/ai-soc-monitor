"""Secure local CLI bootstrap script for creating the first administrator API key.

Usage (PowerShell):
    $env:SOC_BOOTSTRAP_ADMIN_SECRET = "<random-secret-at-least-16-chars>"
    .\\.venv\\Scripts\\python.exe scripts\\bootstrap_admin_key.py --name "initial-admin"
    Remove-Item Env:SOC_BOOTSTRAP_ADMIN_SECRET

The plaintext API key is printed ONCE and only its salted hash is stored in SQLite.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.config import get_settings
from backend.app.core.security import ADMIN_BOOTSTRAP_SCOPES
from backend.app.db.session import dispose_engine, get_session_factory, init_db
from backend.app.db.types import utc_now
from backend.app.services.api_keys import create_api_key, has_active_admin_key

MIN_BOOTSTRAP_SECRET_LENGTH = 16


def bootstrap_admin_key(
    *,
    name: str = "initial-admin",
    description: str = "Initial administrator key created via local bootstrap CLI.",
    expires_days: int | None = None,
) -> tuple[str, str, str | None]:
    """Create the first administrator API key if none exists yet.

    Returns ``(key_id, plaintext_api_key, expires_at_iso)``.
    Raises ``ValueError`` or ``RuntimeError`` when preconditions fail.
    """

    get_settings.cache_clear()
    settings = get_settings()
    bootstrap_secret = (settings.bootstrap_admin_secret or "").strip()
    if len(bootstrap_secret) < MIN_BOOTSTRAP_SECRET_LENGTH:
        raise ValueError(
            "SOC_BOOTSTRAP_ADMIN_SECRET must be set in the environment "
            f"and be at least {MIN_BOOTSTRAP_SECRET_LENGTH} characters long."
        )

    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Key name must not be empty.")

    expires_at = None
    if expires_days is not None:
        if expires_days < 1 or expires_days > 3650:
            raise ValueError("expires_days must be between 1 and 3650.")
        expires_at = utc_now() + timedelta(days=expires_days)

    init_db()
    session_factory = get_session_factory()
    with session_factory() as db:
        if has_active_admin_key(db):
            raise RuntimeError(
                "An active administrator API key already exists. "
                "Use POST /api/v1/auth/api-keys with that key instead."
            )

        record, plaintext_key = create_api_key(
            db,
            name=cleaned_name,
            description=description.strip() or None,
            scopes=ADMIN_BOOTSTRAP_SCOPES,
            expires_at=expires_at,
            actor_type="bootstrap",
            actor_id="local_cli",
            source_ip="127.0.0.1",
            audit_action="api_key.bootstrapped",
        )
        return (
            record.key_id,
            plaintext_key,
            record.expires_at.isoformat() if record.expires_at is not None else None,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create the first administrator API key for AI SOC Monitor."
    )
    parser.add_argument("--name", default="initial-admin", help="Human-readable name for the key.")
    parser.add_argument(
        "--description",
        default="Initial administrator key created via local bootstrap CLI.",
        help="Optional description for the key.",
    )
    parser.add_argument(
        "--expires-days",
        type=int,
        default=None,
        help="Optional expiration window in days (1-3650).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        key_id, plaintext_key, expires_at = bootstrap_admin_key(
            name=args.name,
            description=args.description,
            expires_days=args.expires_days,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        dispose_engine()

    print("Administrator API key created successfully.")
    print(f"Key ID:     {key_id}")
    print(f"Scopes:     {', '.join(scope.value for scope in ADMIN_BOOTSTRAP_SCOPES)}")
    print(f"Expires at: {expires_at or 'never'}")
    print(f"API Key:    {plaintext_key}")
    print("")
    print("IMPORTANT:")
    print("- Store this API key securely now. It will NOT be displayed again.")
    print("- Never commit API keys to Git or save them in source code.")
    print("- Unset SOC_BOOTSTRAP_ADMIN_SECRET from your shell session after bootstrapping.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
