#!/usr/bin/env python3
"""Preflight, verify, install, and rollback an offline Linux bundle.

State is kept as small text files instead of symlinks so the same bundle can
be inspected safely on restricted hosts. No network or shell command is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

FORMAT = "ksecproof-offline-bundle-v1"
TARGET_PLATFORM = "x86_64-linux"


def _relative(value: object) -> Path:
    path = Path(str(value or "").replace("\\", "/"))
    if not str(path) or path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise ValueError(f"unsafe bundle path: {value}")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_bundle(root: Path, *, target_platform: str = TARGET_PLATFORM) -> dict[str, Any]:
    failures: list[str] = []
    if root.is_symlink() or not root.is_dir():
        return {"status": "FAIL", "failures": [f"bundle root is not a directory: {root}"]}
    symlinks = [str(path.relative_to(root)) for path in root.rglob("*") if path.is_symlink()]
    if symlinks:
        return {
            "status": "FAIL",
            "failures": [f"bundle contains symlink: {path}" for path in symlinks],
        }
    manifest_path = root / "bundle-manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return {"status": "FAIL", "failures": ["bundle-manifest.json is missing or symlinked"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "FAIL", "failures": [f"invalid bundle manifest: {exc}"]}
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        failures.append("unsupported bundle manifest format")
    if not isinstance(manifest, dict) or manifest.get("platform") != target_platform:
        failures.append(f"bundle platform must be {target_platform}")
    if not isinstance(manifest, dict) or manifest.get("platform_verified") is not True:
        failures.append("bundle platform is not verified")
    artifacts = manifest.get("artifacts", []) if isinstance(manifest, dict) else []
    if not isinstance(artifacts, list) or not artifacts:
        failures.append("bundle artifacts are missing")
        artifacts = []
    seen: set[Path] = set()
    for index, item in enumerate(artifacts):
        if not isinstance(item, dict):
            failures.append(f"artifacts[{index}] is not an object")
            continue
        try:
            relative = _relative(item.get("name", item.get("path")))
        except ValueError as exc:
            failures.append(str(exc))
            continue
        if relative in seen:
            failures.append(f"duplicate artifact: {relative}")
            continue
        seen.add(relative)
        candidate = root / relative
        if candidate.is_symlink() or not candidate.is_file():
            failures.append(f"missing or symlinked artifact: {relative}")
            continue
        if _sha256(candidate) != item.get("sha256"):
            failures.append(f"sha256 mismatch: {relative}")
        try:
            expected_size = int(item.get("size", item.get("size_bytes", -1)))
        except (TypeError, ValueError):
            expected_size = -1
        if candidate.stat().st_size != expected_size:
            failures.append(f"size mismatch: {relative}")
    return {
        "format": "ksecproof-offline-bundle-verification-v1",
        "status": "PASS" if not failures else "FAIL",
        "platform": manifest.get("platform") if isinstance(manifest, dict) else None,
        "artifact_count": len(artifacts),
        "failures": failures,
    }


def _write_state(path: Path, value: str | None) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    if value is None:
        temporary.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        return
    temporary.write_text(value + "\n", encoding="utf-8")
    os.replace(temporary, path)


def _read_state(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    value = path.read_text(encoding="utf-8").strip()
    return value or None


def install_bundle(bundle: Path, install_root: Path, *, version: str) -> dict[str, Any]:
    result = verify_bundle(bundle)
    if result["status"] != "PASS":
        raise ValueError("bundle verification failed: " + "; ".join(result["failures"]))
    bundle = bundle.resolve()
    if install_root.is_symlink():
        raise ValueError("install root must not be a symlink")
    install_root = install_root.resolve()
    if bundle == install_root or bundle in install_root.parents or install_root in bundle.parents:
        raise ValueError("bundle and install root must be separate directories")
    if not version or Path(version).name != version or version in {".", ".."}:
        raise ValueError("version must be a simple directory name")
    install_root.mkdir(parents=True, exist_ok=True)
    versions = install_root / "versions"
    versions.mkdir(exist_ok=True)
    target = versions / version
    if target.exists():
        raise FileExistsError(f"version is already installed: {version}")
    temporary = versions / f".{version}.tmp"
    temporary.unlink(missing_ok=True)
    shutil.copytree(bundle, temporary, symlinks=False)
    os.replace(temporary, target)
    current = _read_state(install_root / "current")
    _write_state(install_root / "previous", current)
    _write_state(install_root / "current", version)
    return {"status": "PASS", "installed_version": version, "previous_version": current}


def rollback(install_root: Path) -> dict[str, Any]:
    if install_root.is_symlink():
        raise ValueError("install root must not be a symlink")
    install_root = install_root.resolve()
    current = _read_state(install_root / "current")
    previous = _read_state(install_root / "previous")
    if not previous or not (install_root / "versions" / previous).is_dir():
        raise ValueError("no verified previous version is available")
    _write_state(install_root / "current", previous)
    _write_state(install_root / "previous", current)
    return {"status": "PASS", "current_version": previous, "previous_version": current}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("preflight", "verify"):
        command_parser = subparsers.add_parser(command)
        command_parser.add_argument("bundle", type=Path)
    install = subparsers.add_parser("install")
    install.add_argument("bundle", type=Path)
    install.add_argument("--install-root", type=Path, required=True)
    install.add_argument("--version", required=True)
    rollback_parser = subparsers.add_parser("rollback")
    rollback_parser.add_argument("--install-root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command in {"preflight", "verify"}:
            result = verify_bundle(args.bundle)
        elif args.command == "install":
            result = install_bundle(args.bundle, args.install_root, version=args.version)
        else:
            result = rollback(args.install_root)
    except (OSError, ValueError) as exc:
        result = {"status": "FAIL", "failures": [str(exc)]}
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
