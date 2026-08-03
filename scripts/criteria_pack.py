#!/usr/bin/env python3
"""Sign or verify a K-SecProof criteria-pack manifest."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ksecproof.criteria_registry import (
    CriteriaRegistryError,
    assess_pack,
    sign_manifest,
    verify_manifest_signature,
)


def _key_bytes(path: Path) -> bytes:
    data = path.read_bytes()
    if b"-----BEGIN" in data:
        return data
    try:
        return base64.b64decode(data.strip(), validate=True)
    except ValueError:
        return data


def _private_key(path: Path) -> Ed25519PrivateKey:
    data = _key_bytes(path)
    if data.startswith(b"-----BEGIN"):
        return serialization.load_pem_private_key(data, password=None)
    if len(data) != 32:
        raise CriteriaRegistryError("private key must be a 32-byte raw or base64 Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(data)


def _public_key(path: Path) -> Ed25519PublicKey:
    data = _key_bytes(path)
    if data.startswith(b"-----BEGIN"):
        return serialization.load_pem_public_key(data)
    if len(data) != 32:
        raise CriteriaRegistryError("public key must be a 32-byte raw or base64 Ed25519 key")
    return Ed25519PublicKey.from_public_bytes(data)


def _manifest(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("manifest", type=Path)
    sign.add_argument("--key", required=True, type=Path, help="explicit Ed25519 private-key file")
    sign.add_argument("--key-id", required=True)
    sign.add_argument("--output", required=True, type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("manifest", type=Path)
    verify.add_argument("--key", required=True, type=Path, help="explicit Ed25519 public-key file")
    args = parser.parse_args()
    try:
        manifest = _manifest(args.manifest)
        if args.command == "sign":
            output = sign_manifest(manifest, _private_key(args.key), key_id=args.key_id)
            args.output.write_text(
                json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            print(f"signed {args.output}")
            return 0
        valid = verify_manifest_signature(manifest, _public_key(args.key))
        status = assess_pack(manifest)
        if not valid:
            print("signature: INVALID")
            return 1
        if not status.valid:
            print("governance: INVALID: " + "; ".join(status.errors))
            return 1
        print("signature: VALID")
        return 0
    except (OSError, json.JSONDecodeError, ValueError, TypeError, CriteriaRegistryError) as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
