#!/usr/bin/env python3
"""Verify that a criteria pack still matches its operator-supplied source file."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

try:
    from scripts.generate_technical_alpha_packs import parse_isms, parse_nis
except ModuleNotFoundError:  # direct ``python scripts/verify_criteria_source.py`` execution
    from generate_technical_alpha_packs import parse_isms, parse_nis


def _source_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_controls(pack_id: str, source: Path) -> list[dict[str, str]]:
    if pack_id == "org.ksecproof.nis-cybersecurity-2026":
        return [
            {"control_id": f"NIS-2026-{row['question_id']}", "name": row["name"]}
            for row in parse_nis(source)
        ]
    if pack_id == "org.ksecproof.isms-p-latest":
        return [
            {"control_id": f"ISMS-P-{row['control_id']}", "name": row["name"]}
            for row in parse_isms(source)
        ]
    raise ValueError(f"unsupported source-derived pack: {pack_id}")


def verify_source(manifest: dict[str, Any], source: Path) -> dict[str, Any]:
    pack_id = str(manifest.get("pack_id", ""))
    actual_hash = _source_hash(source)
    registers = manifest.get("rights", {}).get("source_register", [])
    expected_hash = registers[0].get("sha256") if registers else None
    expected = _expected_controls(pack_id, source)
    controls = manifest.get("controls", [])
    mismatches = [
        {"index": index, "expected": left, "actual": right}
        for index, (left, right) in enumerate(zip(expected, controls, strict=False))
        if left != {key: right.get(key) for key in ("control_id", "name")}
    ]
    if len(expected) != len(controls):
        mismatches.append(
            {
                "expected_control_count": len(expected),
                "actual_control_count": len(controls),
            }
        )
    errors = []
    if expected_hash != actual_hash:
        errors.append("source SHA-256 does not match the manifest source register")
    if mismatches:
        errors.append("source criteria do not match the manifest controls")
    return {
        "schema": "ksecproof-criteria-source-verification-v1",
        "status": "PASS" if not errors else "FAIL",
        "pack_id": pack_id,
        "source": str(source.resolve()),
        "source_sha256": actual_hash,
        "registered_sha256": expected_hash,
        "source_rows": len(expected),
        "pack_controls": len(controls),
        "mismatches": mismatches[:20],
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        manifest = json.loads(args.pack.read_text(encoding="utf-8"))
        result = verify_source(manifest, args.source)
    except (OSError, json.JSONDecodeError, TypeError, ValueError, IndexError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
