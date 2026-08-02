"""Local password hashing for the explicit offline session-auth option."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets


def password_hash(password: str, *, rounds: int = 310_000) -> str:
    if not password or not 100_000 <= rounds <= 2_000_000:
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


def verify_password(password: str, encoded: str) -> bool:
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
