"""Small, explicit cryptographic boundaries for stored document objects."""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OBJECT_MAGIC = b"KSP-OBJECT-1\0"
NONCE_BYTES = 12


def object_key() -> bytes | None:
    value = os.getenv("KSECPROOF_OBJECT_KEY_B64")
    if not value:
        return None
    try:
        key = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("KSECPROOF_OBJECT_KEY_B64 must be base64") from exc
    if len(key) not in {16, 24, 32}:
        raise ValueError("KSECPROOF_OBJECT_KEY_B64 must decode to an AES key")
    return key


def encrypt_object(data: bytes, key: bytes | None = None) -> bytes:
    key = key or object_key()
    if key is None:
        return data
    nonce = os.urandom(NONCE_BYTES)
    return OBJECT_MAGIC + nonce + AESGCM(key).encrypt(nonce, data, OBJECT_MAGIC)


def decrypt_object(data: bytes, key: bytes | None = None, *, required: bool = False) -> bytes:
    if not data.startswith(OBJECT_MAGIC):
        if required:
            raise ValueError("encrypted object is required")
        return data
    key = key or object_key()
    if key is None:
        raise ValueError("KSECPROOF_OBJECT_KEY_B64 is required to read an encrypted object")
    nonce_start = len(OBJECT_MAGIC)
    nonce_end = nonce_start + NONCE_BYTES
    if len(data) <= nonce_end:
        raise ValueError("encrypted object is truncated")
    try:
        return AESGCM(key).decrypt(data[nonce_start:nonce_end], data[nonce_end:], OBJECT_MAGIC)
    except InvalidTag as exc:
        raise ValueError("encrypted object authentication failed") from exc
