#!/usr/bin/env python3
"""Offline release-gate completeness reporting for a K-SecProof bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

GATES = (
    "PLATFORM",
    "SBOM",
    "LICENSES",
    "SECRETS",
    "SAST",
    "CONTAINER",
    "AV",
    "CHROMIUM",
    "FONTS",
)
DEFAULT_PATTERNS = {
    "PLATFORM": ("bundle-manifest.json",),
    "SBOM": ("*.cdx.json", "*.spdx.json", "sbom*.json"),
    "LICENSES": ("LICENSE", "NOTICE", "licenses/*", "licenses*.json", "THIRD_PARTY_NOTICES*"),
    "SECRETS": ("*secret*report*", "gitleaks*.json", "secrets*.json"),
    "SAST": ("*sast*", "*semgrep*", "*codeql*"),
    "CONTAINER": ("*container*report*", "*image*digest*", "*.oci.tar", "*.oci.tar.gz"),
    "AV": ("*av*manifest*", "*clamav*", "*antivirus*"),
    "CHROMIUM": ("*chromium*", "*playwright*"),
    "FONTS": ("*.ttf", "*.otf", "*font*manifest*"),
}


def _matches(root: Path, patterns: Iterable[str]) -> list[str]:
    found: set[str] = set()
    for pattern in patterns:
        found.update(
            str(path.relative_to(root))
            for path in root.glob(pattern)
            if path.is_file() and not path.is_symlink()
        )
        found.update(
            str(path.relative_to(root))
            for path in root.rglob(pattern)
            if path.is_file() and not path.is_symlink()
        )
    return sorted(found)


def _verify_manifest_artifacts(root: Path, manifest: dict[str, object]) -> list[str]:
    failures: list[str] = []
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return ["bundle manifest has no artifacts list"]
    seen: set[str] = set()
    for item in artifacts:
        if not isinstance(item, dict):
            failures.append("bundle manifest artifact is not an object")
            continue
        relative = str(item.get("path") or item.get("name") or "")
        if not relative or relative in seen:
            failures.append(f"invalid or duplicate artifact path: {relative}")
            continue
        seen.add(relative)
        raw_candidate = root / relative
        if raw_candidate.is_symlink():
            failures.append(f"artifact missing or symlinked: {relative}")
            continue
        candidate = raw_candidate.resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            failures.append(f"artifact escapes bundle root: {relative}")
            continue
        if candidate.is_symlink() or not candidate.is_file():
            failures.append(f"artifact missing or symlinked: {relative}")
            continue
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if digest != item.get("sha256"):
            failures.append(f"artifact sha256 mismatch: {relative}")
        try:
            expected_size = int(item.get("size", item.get("size_bytes", -1)))
        except (TypeError, ValueError):
            expected_size = -1
        if expected_size != candidate.stat().st_size:
            failures.append(f"artifact size mismatch: {relative}")
    return failures


def _license_report_failures(root: Path, paths: list[str]) -> list[str]:
    failures: list[str] = []
    for relative in paths:
        path = root / relative
        if path.suffix.lower() != ".json":
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if payload.get("format") != "ksecproof-license-report-v1":
            continue
        unknown = payload.get("unknown_license_count")
        if isinstance(unknown, bool) or not isinstance(unknown, int):
            failures.append(f"license report has invalid unknown_license_count: {relative}")
        elif unknown > 0:
            failures.append(f"license report has {unknown} unknown licenses: {relative}")
    return failures


def check_bundle(root: Path, explicit: dict[str, list[str]] | None = None) -> dict[str, object]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"bundle root must be a directory: {root}")
    explicit = explicit or {}
    gates: dict[str, dict[str, object]] = {}
    for gate in GATES:
        paths = []
        for value in explicit.get(gate, []):
            raw_candidate = root / value
            candidate = raw_candidate.resolve()
            if (
                raw_candidate.is_symlink()
                or root.resolve() not in candidate.parents
                or not candidate.is_file()
            ):
                continue
            paths.append(str(candidate.relative_to(root)))
        paths = sorted(set(paths) | set(_matches(root, DEFAULT_PATTERNS[gate])))
        status = "PASS" if paths else "FAIL"
        if gate == "PLATFORM" and paths:
            try:
                manifest_path = root / paths[0]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if manifest.get("platform") != "x86_64-linux" or not manifest.get(
                    "platform_verified", False
                ):
                    status = "FAIL"
                manifest_failures = _verify_manifest_artifacts(root, manifest)
                if manifest_failures:
                    status = "FAIL"
                    paths.extend(f"! {failure}" for failure in manifest_failures)
            except (OSError, json.JSONDecodeError):
                status = "FAIL"
        if gate == "LICENSES" and paths:
            license_failures = _license_report_failures(root, paths)
            if license_failures:
                status = "FAIL"
                paths.extend(f"! {failure}" for failure in license_failures)
        gates[gate] = {"status": status, "artifacts": paths}
    return {
        "format": "ksecproof-release-gates-v1",
        "root": str(root),
        "internet_required": False,
        "status": "PASS" if all(item["status"] == "PASS" for item in gates.values()) else "FAIL",
        "gates": gates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--artifact", action="append", default=[], metavar="GATE=PATH")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    explicit: dict[str, list[str]] = {}
    for item in args.artifact:
        try:
            gate, path = item.split("=", 1)
        except ValueError:
            parser.error("--artifact must use GATE=PATH")
        if gate not in GATES:
            parser.error(f"unknown gate: {gate}")
        explicit.setdefault(gate, []).append(path)
    result = check_bundle(args.root, explicit)
    encoded = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output and not args.dry_run:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
