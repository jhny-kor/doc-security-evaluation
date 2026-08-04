"""Local password hashing for the explicit offline session-auth option."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, exceptions

_ARGON2 = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def _legacy_pbkdf2_hash(password: str, rounds: int) -> str:
    if not 100_000 <= rounds <= 2_000_000:
        raise ValueError("password and a safe PBKDF2 round count are required")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return "$".join(
        (
            "pbkdf2_sha256",
            str(rounds),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(digest).decode("ascii"),
        )
    )


def password_hash(password: str, *, rounds: int | None = None) -> str:
    """Hash new passwords with Argon2id; retain explicit PBKDF2 for migration tools."""
    if not password:
        raise ValueError("password is required")
    if rounds is not None:
        return _legacy_pbkdf2_hash(password, rounds)
    return _ARGON2.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    if encoded.startswith("$argon2id$"):
        try:
            return _ARGON2.verify(encoded, password)
        except (exceptions.InvalidHashError, exceptions.VerificationError):
            return False
    try:
        scheme, rounds_text, salt_text, digest_text = encoded.split("$", 3)
        rounds = int(rounds_text)
        salt = base64.b64decode(salt_text, validate=True)
        expected = base64.b64decode(digest_text, validate=True)
    except (ValueError, TypeError):
        return False
    if scheme != "pbkdf2_sha256" or not 100_000 <= rounds <= 2_000_000:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return hmac.compare_digest(actual, expected)


def needs_rehash(encoded: str) -> bool:
    """Return whether a valid login should be rewritten with current Argon2id settings."""
    if not encoded.startswith("$argon2id$"):
        return True
    try:
        return _ARGON2.check_needs_rehash(encoded)
    except exceptions.VerificationError:
        return True
