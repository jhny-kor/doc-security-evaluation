#!/usr/bin/env python3
"""Compute double-label and Rules MVP/Pilot metrics from a JSON dataset."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ksecproof.pilot import PilotDataError, compute_metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path, help="JSON array or {\"records\": [...]} file")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        payload = json.loads(args.labels.read_text(encoding="utf-8"))
        records = payload.get("records") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            raise PilotDataError("labels must be a JSON array or an object with records")
        result = compute_metrics(records)
    except (OSError, json.JSONDecodeError, PilotDataError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
