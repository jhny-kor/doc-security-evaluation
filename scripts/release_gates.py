#!/usr/bin/env python3
"""Offline release-gate completeness reporting for a K-SecProof bundle."""

from __future__ import annotations

import argparse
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
    "LICENSES": ("LICENSE", "NOTICE", "licenses/*", "THIRD_PARTY_NOTICES*"),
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
        found.update(str(path.relative_to(root)) for path in root.glob(pattern) if path.is_file())
        found.update(str(path.relative_to(root)) for path in root.rglob(pattern) if path.is_file())
    return sorted(found)


def check_bundle(root: Path, explicit: dict[str, list[str]] | None = None) -> dict[str, object]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"bundle root must be a directory: {root}")
    explicit = explicit or {}
    gates: dict[str, dict[str, object]] = {}
    for gate in GATES:
        paths = []
        for value in explicit.get(gate, []):
            candidate = (root / value).resolve()
            if root not in candidate.parents or not candidate.is_file():
                continue
            paths.append(str(candidate.relative_to(root)))
        paths = sorted(set(paths) | set(_matches(root, DEFAULT_PATTERNS[gate])))
        status = "PASS" if paths else "FAIL"
        if gate == "PLATFORM" and paths:
            try:
                manifest = json.loads((root / paths[0]).read_text(encoding="utf-8"))
                if manifest.get("platform") != "x86_64-linux" or not manifest.get(
                    "platform_verified", False
                ):
                    status = "FAIL"
            except (OSError, json.JSONDecodeError):
                status = "FAIL"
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
