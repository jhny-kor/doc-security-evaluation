#!/usr/bin/env python3
"""Build a deterministic manifest bundle from already-approved local artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
from pathlib import Path


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _has_symlink_ancestor(path: Path, *, stop: Path) -> bool:
    current = path.parent
    stop = stop.resolve()
    while True:
        if current.is_symlink():
            return True
        if current.resolve() == stop:
            return False
        if current.parent == current:
            return False
        current = current.parent


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--artifact", action="append", type=Path, default=[])
    parser.add_argument("--target-platform", default="x86_64-linux")
    args = parser.parse_args()
    if args.output.is_symlink():
        parser.error(f"output directory must not be a symlink: {args.output}")
    args.output.mkdir(parents=True, exist_ok=True)
    output = args.output.resolve()
    entries: list[dict[str, str]] = []
    seen_names: set[str] = set()
    for source in args.artifact:
        if source.is_symlink() or not source.is_file():
            parser.error(f"artifact must be a regular file: {source}")
        if _has_symlink_ancestor(source, stop=Path(source.anchor or ".")):
            parser.error(f"artifact path contains a symlinked directory: {source}")
        source_resolved = source.resolve()
        try:
            source_resolved.relative_to(output)
        except ValueError:
            pass
        else:
            parser.error(f"artifact must not be inside output directory: {source}")
        if source.name in seen_names:
            parser.error(f"artifacts must have unique basenames: {source.name}")
        seen_names.add(source.name)
        target = output / source.name
        shutil.copy2(source, target)
        entries.append(
            {"name": target.name, "sha256": digest(target), "size": str(target.stat().st_size)}
        )
    manifest = {
        "format": "ksecproof-offline-bundle-v1",
        "platform": args.target_platform,
        "builder_machine": platform.machine(),
        "platform_verified": (
            args.target_platform == "x86_64-linux" and platform.machine() in {"x86_64", "amd64"}
        ),
        "internet_required": False,
        "artifacts": sorted(entries, key=lambda item: item["name"]),
        "required_external_checks": [
            "SBOM",
            "LICENSE_NOTICE",
            "AV_DATA",
            "CHROMIUM_FONT",
            "BACKUP_RESTORE",
        ],
    }
    (args.output / "bundle-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (args.output / "SHA256SUMS").write_text(
        "".join(f"{item['sha256']}  {item['name']}\n" for item in manifest["artifacts"]),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
