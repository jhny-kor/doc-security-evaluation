#!/usr/bin/env python3
"""Sign an offline Rules MVP/Pilot evidence manifest with Ed25519."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ksecproof.criteria_registry import sign_manifest


def _private_key(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    if b"-----BEGIN" in data:
        return serialization.load_pem_private_key(data, password=None)
    try:
        data = base64.b64decode(data.strip(), validate=True)
    except ValueError:
        pass
    if len(data) != 32:
        raise ValueError("private key must be a 32-byte raw, base64, or PEM Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    payload = json.loads(args.evidence.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        parser.error("evidence must be a JSON object")
    signed = sign_manifest(payload, _private_key(args.key), key_id=args.key_id)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(signed, ensure_ascii=False, indent=2) + "\n"
    args.output.write_text(encoded, encoding="utf-8")
    print(f"signed {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
