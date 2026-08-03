#!/usr/bin/env python3
"""Verify a Windows x86_64 bundle without executing its binaries."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REQUIRED = (
    "K-SecProof.exe",
)
CRITERIA_PACK_IDS = (
    "org.ksecproof.dev-document-control",
    "org.ksecproof.nis-cybersecurity-2026",
    "org.ksecproof.isms-p-latest",
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.replace("\\", "/")
    parts = normalized.split("/")
    if normalized.startswith("/") or ":" in parts[0] or any(
        part in {"", ".", ".."} for part in parts
    ):
        return None
    return "/".join(parts)


def verify(root: Path) -> dict[str, object]:
    failures: list[str] = []
    manifest_path = root / "bundle-manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "format": "ksecproof-windows-bundle-verification-v1",
            "status": "FAIL",
            "failures": [str(exc)],
        }
    if manifest.get("target") != "windows-x86_64":
        failures.append("bundle target is not windows-x86_64")
    if manifest.get("internet_required_at_runtime") is not False:
        failures.append("runtime internet requirement is not explicitly false")
    artifacts = manifest.get("artifacts", [])
    if not isinstance(artifacts, list):
        failures.append("bundle manifest artifacts must be a list")
        artifacts = []
    by_path: dict[str, dict[str, object]] = {}
    root = root.resolve()
    for item in artifacts:
        if not isinstance(item, dict):
            failures.append("bundle manifest artifact is not an object")
            continue
        relative = _safe_relative(item.get("path"))
        if relative is None:
            failures.append(f"invalid artifact path: {item.get('path')}")
            continue
        if relative in by_path:
            failures.append(f"duplicate artifact path: {relative}")
            continue
        by_path[relative] = item
        raw_path = root / Path(relative)
        path = raw_path.resolve()
        if raw_path.is_symlink() or root not in path.parents or not path.is_file():
            failures.append(f"artifact missing or symlinked: {relative}")
            continue
        if (
            not isinstance(item.get("sha256"), str)
            or len(item["sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in item["sha256"].lower())
        ):
            failures.append(f"invalid sha256: {relative}")
        else:
            try:
                if _sha256(path) != item["sha256"]:
                    failures.append(f"sha256 mismatch: {relative}")
            except OSError:
                failures.append(f"artifact unreadable: {relative}")
        try:
            expected_size = int(item.get("size", -1))
        except (TypeError, ValueError):
            expected_size = -1
        if expected_size != path.stat().st_size:
            failures.append(f"size mismatch: {relative}")
    required_paths = list(REQUIRED)
    for pack_id in CRITERIA_PACK_IDS:
        candidates = (
            f"_internal/criteria-packs/{pack_id}/manifest.json",
            f"criteria-packs/{pack_id}/manifest.json",
        )
        required = next((candidate for candidate in candidates if candidate in by_path), None)
        if required is None:
            failures.append(f"required artifact missing: criteria pack {pack_id}")
            continue
        required_paths.append(required)
    for required in required_paths:
        item = by_path.get(required)
        path = root / Path(required)
        if item is None or path.is_symlink() or not path.is_file():
            failures.append(f"required artifact missing: {required}")
            continue
        if _sha256(path) != item.get("sha256"):
            failures.append(f"sha256 mismatch: {required}")
    return {
        "format": "ksecproof-windows-bundle-verification-v1",
        "root": str(root),
        "target": manifest.get("target"),
        "artifact_count": len(artifacts) if isinstance(artifacts, list) else 0,
        "status": "PASS" if not failures else "FAIL",
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
