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


def _release_missing(names: set[str]) -> list[str]:
    lowered = {name.casefold() for name in names}
    checks = {
        "parser_python_wheel": lambda: any(name.endswith(".whl") for name in lowered),
        "parser_npm_tarball": lambda: any(name.endswith((".tgz", ".tar.gz")) for name in lowered),
        "migration_sql": lambda: any(name.endswith(".sql") for name in lowered),
        "criteria_pack": lambda: any(
            "criteria" in name and name.endswith(".json") for name in lowered
        ),
        "chromium_font": lambda: any(
            name.endswith((".ttf", ".otf")) and ("noto" in name or "font" in name)
            for name in lowered
        ),
        "av_data": lambda: any(
            any(token in name for token in ("av", "clamav", ".cvd")) for name in lowered
        ),
        "oci_digest": lambda: any(
            any(token in name for token in ("oci", "image-digest", "container")) for name in lowered
        ),
        "image_signature": lambda: any(
            any(token in name for token in ("signature", "cosign"))
            or name.endswith((".sig", ".asc"))
            for name in lowered
        ),
        "sbom": lambda: any("sbom" in name for name in lowered),
        "license_notice": lambda: any(
            any(token in name for token in ("license", "notice")) for name in lowered
        ),
        "backup_restore": lambda: any(
            any(token in name for token in ("backup", "restore", "recovery")) for name in lowered
        ),
    }
    return [name for name, check in checks.items() if not check()]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--artifact", action="append", type=Path, default=[])
    parser.add_argument("--target-platform", default="x86_64-linux")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument(
        "--release",
        action="store_true",
        help="require the complete offline release artifact family before writing the manifest",
    )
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
    operations_source = Path(__file__).with_name("offline_bundle.py")
    operations_target = output / operations_source.name
    if operations_target.name in seen_names:
        parser.error(
            f"artifact name is reserved by the offline operations tool: {operations_target.name}"
        )
    shutil.copy2(operations_source, operations_target)
    entries.append(
        {
            "name": operations_target.name,
            "sha256": digest(operations_target),
            "size": str(operations_target.stat().st_size),
        }
    )
    if args.release:
        missing = _release_missing(seen_names)
        if missing:
            parser.error("release bundle is missing: " + ", ".join(missing))
    manifest = {
        "format": "ksecproof-offline-bundle-v1",
        "profile": "RELEASE" if args.release else "TECHNICAL_ALPHA",
        "version": args.version,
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
            "IMAGE_SIGNATURE",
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
