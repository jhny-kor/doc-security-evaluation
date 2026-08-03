#!/usr/bin/env python3
"""Verify locally supplied parser artifacts against the immutable lock contract."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_lock(lock: dict, artifacts: dict[str, Path], *, require_pinned: bool = False) -> dict:
    results = []
    for candidate in lock.get("candidates", []):
        adapter_id = str(candidate.get("adapter_id", ""))
        path = artifacts.get(adapter_id)
        expected = candidate.get("wheel_sha256") or candidate.get("npm_tarball_sha256")
        if not expected:
            status = "FAILED" if require_pinned else "UNMEASURED"
            detail = (
                "immutable artifact digest is required by --require-pinned"
                if require_pinned
                else "immutable artifact digest is not recorded"
            )
        elif path is None:
            status = "MISSING"
            detail = "local artifact was not supplied"
        elif path.is_symlink() or not path.is_file():
            status = "FAILED"
            detail = "artifact is not a regular file"
        else:
            actual = _digest(path)
            status = "PASS" if actual == expected else "FAILED"
            detail = actual
        results.append({"adapter_id": adapter_id, "status": status, "detail": detail})
    overall = "PASS"
    if any(item["status"] in {"FAILED", "MISSING"} for item in results):
        overall = "FAILED"
    elif any(item["status"] != "PASS" for item in results):
        overall = "UNMEASURED"
    return {
        "format": "ksecproof-parser-lock-verification-v1",
        "lock_status": lock.get("status"),
        "overall": overall,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("docs/parser-lock.json"))
    parser.add_argument("--artifact", action="append", default=[], metavar="ADAPTER=PATH")
    parser.add_argument("--require-pinned", action="store_true")
    args = parser.parse_args(argv)
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    artifacts: dict[str, Path] = {}
    for item in args.artifact:
        try:
            adapter_id, path = item.split("=", 1)
        except ValueError:
            parser.error("--artifact must use ADAPTER=PATH")
        artifacts[adapter_id] = Path(path)
    result = verify_lock(lock, artifacts, require_pinned=args.require_pinned)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if result["overall"] == "FAILED":
        return 1
    return 0 if result["overall"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
