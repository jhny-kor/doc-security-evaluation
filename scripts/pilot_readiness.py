#!/usr/bin/env python3
"""Evaluate the supplied evidence for Rules MVP or Pilot release."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ksecproof.readiness import PASS, check_readiness, load_json


def _load_if_present(path: Path | None) -> dict:
    if path is None or not path.exists():
        return {}
    return load_json(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("rules-mvp", "pilot"), default="pilot")
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--metrics", type=Path)
    parser.add_argument("--pack", action="append", required=True, type=Path)
    parser.add_argument(
        "--evidence-root",
        type=Path,
        help="directory containing the signed evidence_artifacts paths",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        evidence = _load_if_present(args.evidence)
        metrics = _load_if_present(args.metrics)
        result = check_readiness(
            evidence=evidence,
            pack_paths=args.pack,
            metrics=metrics,
            stage=args.stage,
            evidence_root=args.evidence_root,
            require_artifacts=True,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if result["status"] == PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
