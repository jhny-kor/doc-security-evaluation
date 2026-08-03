#!/usr/bin/env python3
"""Sign and verify an offline K-SecProof update manifest."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ksecproof.criteria_registry import sign_manifest, verify_manifest_signature

FORMAT = "ksecproof-offline-update-v1"
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _version(value: object) -> tuple[int, int, int] | None:
    match = _VERSION.fullmatch(str(value or ""))
    return tuple(int(item) for item in match.groups()) if match else None


def verify_update(
    manifest: dict[str, Any],
    trusted_public_keys: dict[str, Ed25519PublicKey],
    *,
    current_version: str | None = None,
    artifact_root: Path | None = None,
) -> dict[str, Any]:
    failures: list[str] = []
    if manifest.get("format") != FORMAT:
        failures.append("invalid update manifest format")
    version = _version(manifest.get("version"))
    previous = manifest.get("previous_version")
    previous_version = None if previous is None else _version(previous)
    if version is None:
        failures.append("version must use MAJOR.MINOR.PATCH")
    if previous is not None and previous_version is None:
        failures.append("previous_version must use MAJOR.MINOR.PATCH or null")
    if version and previous_version and version <= previous_version:
        failures.append("version must be newer than previous_version")
    if current_version is not None:
        current = _version(current_version)
        if current is None:
            failures.append("current_version must use MAJOR.MINOR.PATCH")
        elif previous != current_version:
            failures.append("previous_version does not match installed version")
        elif version and version <= current:
            failures.append("update version is not newer than installed version")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        failures.append("artifacts must be a non-empty array")
        artifacts = []
    paths: set[str] = set()
    root = None
    if artifact_root is not None:
        if artifact_root.is_symlink() or not artifact_root.is_dir():
            failures.append("artifact root must be a regular directory")
        else:
            root = artifact_root.resolve()
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict):
            failures.append(f"artifacts[{index}] must be an object")
            continue
        path = artifact.get("path")
        normalized = str(path or "").replace("\\", "/")
        if (
            not normalized
            or normalized.startswith("/")
            or ":" in normalized.split("/")[0]
            or any(part in {"", ".", ".."} for part in normalized.split("/"))
        ):
            failures.append(f"artifacts[{index}] has an unsafe path")
        elif normalized in paths:
            failures.append(f"duplicate artifact path: {normalized}")
        paths.add(normalized)
        digest = artifact.get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            failures.append(f"artifacts[{index}] has an invalid sha256")
        if root is not None and normalized:
            candidate = (root / normalized).resolve()
            try:
                candidate.relative_to(root)
            except ValueError:
                failures.append(f"artifacts[{index}] escapes artifact root")
            else:
                raw_candidate = root / normalized
                if raw_candidate.is_symlink() or not candidate.is_file():
                    failures.append(f"artifact is missing or symlinked: {normalized}")
                elif isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
                    hasher = hashlib.sha256()
                    with candidate.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            hasher.update(chunk)
                    if hasher.hexdigest() != digest:
                        failures.append(f"artifact sha256 mismatch: {normalized}")
    signature = manifest.get("signature")
    key_id = signature.get("key_id") if isinstance(signature, dict) else None
    public_key = trusted_public_keys.get(str(key_id))
    if public_key is None:
        failures.append("signature key is not trusted")
    elif not verify_manifest_signature(manifest, public_key):
        failures.append("signature is invalid")
    return {
        "format": "ksecproof-offline-update-verification-v1",
        "status": "PASS" if not failures else "FAIL",
        "version": manifest.get("version"),
        "previous_version": previous,
        "artifact_count": len(artifacts),
        "artifact_root_checked": str(root) if root else None,
        "failures": failures,
    }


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


def _public_key(path: Path) -> Ed25519PublicKey:
    data = path.read_bytes()
    if b"-----BEGIN" in data:
        return serialization.load_pem_public_key(data)
    try:
        data = base64.b64decode(data.strip(), validate=True)
    except ValueError:
        pass
    if len(data) != 32:
        raise ValueError("public key must be a 32-byte raw, base64, or PEM Ed25519 key")
    return Ed25519PublicKey.from_public_bytes(data)


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("manifest must be a JSON object")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    sign_parser = subparsers.add_parser("sign")
    sign_parser.add_argument("manifest", type=Path)
    sign_parser.add_argument("--key", type=Path, required=True)
    sign_parser.add_argument("--key-id", required=True)
    sign_parser.add_argument("--output", type=Path, required=True)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("manifest", type=Path)
    verify_parser.add_argument("--key-id", required=True)
    verify_parser.add_argument("--public-key", type=Path, required=True)
    verify_parser.add_argument("--current-version")
    verify_parser.add_argument(
        "--artifact-root",
        type=Path,
        help="directory containing the files listed in the signed update manifest",
    )
    args = parser.parse_args(argv)
    if args.command == "sign":
        payload = _load_json(args.manifest)
        payload.setdefault("format", FORMAT)
        payload.setdefault("previous_version", None)
        signed = sign_manifest(payload, _private_key(args.key), key_id=args.key_id)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(signed, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"signed {args.output}")
        return 0
    result = verify_update(
        _load_json(args.manifest),
        {args.key_id: _public_key(args.public_key)},
        current_version=args.current_version,
        artifact_root=args.artifact_root,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
