"""Cryptographic helpers and permission scopes for API key authentication."""

import hashlib
import hmac
import re
import secrets
from enum import StrEnum

API_KEY_PREFIX = "aisoc"
KEY_ID_PATTERN = re.compile(r"^key_[0-9a-f]{16}$")
# Dummy salted SHA-256 hash used to keep verification timing uniform when a key_id is absent.
_DUMMY_STORED_HASH = (
    "sha256$00000000000000000000000000000000$"
    "0000000000000000000000000000000000000000000000000000000000000000"
)


class APIKeyScope(StrEnum):
    """Explicit permission scopes assigned to API keys."""

    EVENTS_READ = "events:read"
    EVENTS_WRITE = "events:write"
    EVENTS_STATUS_WRITE = "events:status:write"
    ALERTS_READ = "alerts:read"
    ALERTS_MANAGE = "alerts:manage"
    ADMIN = "admin"


ADMIN_BOOTSTRAP_SCOPES: tuple[APIKeyScope, ...] = (
    APIKeyScope.EVENTS_READ,
    APIKeyScope.EVENTS_WRITE,
    APIKeyScope.EVENTS_STATUS_WRITE,
    APIKeyScope.ALERTS_READ,
    APIKeyScope.ALERTS_MANAGE,
    APIKeyScope.ADMIN,
)


def generate_api_key_material() -> tuple[str, str, str]:
    """Generate a new (key_id, plaintext_api_key, stored_key_hash) tuple.

    The plaintext key contains 256 bits of CSPRNG entropy and must only be
    shown once to the caller at creation time.
    """

    key_id = f"key_{secrets.token_hex(8)}"
    secret = secrets.token_urlsafe(32)
    plaintext_key = f"{API_KEY_PREFIX}.{key_id}.{secret}"
    key_hash = hash_api_key(plaintext_key)
    return key_id, plaintext_key, key_hash


def hash_api_key(plaintext_key: str, *, salt: str | None = None) -> str:
    """Hash a high-entropy API key with a per-key random salt using SHA-256."""

    chosen_salt = salt if salt is not None else secrets.token_hex(16)
    digest = hashlib.sha256(f"{chosen_salt}:{plaintext_key}".encode("utf-8")).hexdigest()
    return f"sha256${chosen_salt}${digest}"


def verify_api_key_hash(plaintext_key: str, stored_hash: str) -> bool:
    """Verify a presented API key against a stored salted hash in constant time."""

    try:
        algorithm, salt, expected_digest = stored_hash.split("$", 2)
    except ValueError:
        hmac.compare_digest("a", "b")
        return False

    if algorithm != "sha256" or not salt or not expected_digest:
        hmac.compare_digest("a", "b")
        return False

    candidate_digest = hashlib.sha256(f"{salt}:{plaintext_key}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate_digest, expected_digest)


def run_dummy_hash_verification(plaintext_key: str) -> None:
    """Perform a dummy hash check when no matching key_id exists."""

    verify_api_key_hash(plaintext_key, _DUMMY_STORED_HASH)


def parse_api_key_id(plaintext_key: str) -> str | None:
    """Extract the public key_id from a formatted API key, or None if malformed."""

    if not plaintext_key or len(plaintext_key) > 256 or "\x00" in plaintext_key:
        return None
    parts = plaintext_key.split(".")
    if len(parts) != 3:
        return None
    prefix, key_id, secret = parts
    if prefix != API_KEY_PREFIX or not KEY_ID_PATTERN.fullmatch(key_id) or len(secret) < 32:
        return None
    return key_id
