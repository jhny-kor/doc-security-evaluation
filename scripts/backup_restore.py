#!/usr/bin/env python3
"""Local backup metadata, PostgreSQL backup, and restore rehearsal checks.

The default snapshot/restore-verification paths use operator-supplied local
files.  The explicit ``live-*`` commands invoke only local PostgreSQL client
tools with an operator-supplied database URL; they do not contact any other
service.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

FORMAT = "ksecproof-backup-set-v1"
KINDS = {"postgres", "objects", "keys"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(source: Path) -> list[Path]:
    if source.is_symlink() or not source.exists():
        raise ValueError(f"snapshot source is missing or symlinked: {source}")
    if source.is_file():
        return [source]
    return sorted(path for path in source.rglob("*") if path.is_file() and not path.is_symlink())


def _entry(kind: str, source_root: Path, path: Path, snapshot_id: str) -> dict[str, Any]:
    return {
        "snapshot_id": snapshot_id,
        "kind": kind,
        "path": str(path.relative_to(source_root)) if source_root.is_dir() else path.name,
        "sha256": _sha256(path),
        "size_bytes": path.stat().st_size,
        "modified_at": datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat(),
    }


def snapshot_metadata(
    *,
    postgres: Path | None = None,
    objects: Path | None = None,
    keys: Path | None = None,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    sources = {"postgres": postgres, "objects": objects, "keys": keys}
    snapshot_id = snapshot_id or str(uuid4())
    entries: list[dict[str, Any]] = []
    for kind, source in sources.items():
        if source is not None:
            entries.extend(_entry(kind, source, path, snapshot_id) for path in _files(source))
    return {
        "format": FORMAT,
        "snapshot_id": snapshot_id,
        "created_at": datetime.now(UTC).isoformat(),
        "internet_required": False,
        "entries": entries,
        "required_kinds": sorted(KINDS),
        "supplied_kinds": [kind for kind, source in sources.items() if source is not None],
        "complete": all(source is not None for source in sources.values()),
    }


def _run_postgres_command(command: list[str], *, timeout: float = 3_600.0) -> None:
    executable = shutil.which(command[0])
    if not executable:
        raise ValueError(f"required PostgreSQL tool is not installed: {command[0]}")
    environment = {
        key: value
        for key, value in os.environ.items()
        if key.startswith("PG") or key in {"PATH", "HOME", "TEMP", "TMPDIR"}
    }
    try:
        result = subprocess.run(
            [executable, *command[1:]],
            capture_output=True,
            check=False,
            timeout=timeout,
            env=environment,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("PostgreSQL backup operation timed out") from exc
    if result.returncode != 0:
        raise ValueError("PostgreSQL backup operation failed")


def live_pg_dump(
    database_url: str, output: Path, *, snapshot_id: str | None = None
) -> dict[str, Any]:
    if not database_url.strip():
        raise ValueError("database URL is required")
    if output.is_symlink() or output.exists():
        raise ValueError(f"PostgreSQL dump output must be a new regular path: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    _run_postgres_command(
        ["pg_dump", "--format=custom", "--no-owner", "--file", str(output), database_url]
    )
    return {
        "path": str(output),
        "sha256": _sha256(output),
        "size_bytes": output.stat().st_size,
        "snapshot_id": snapshot_id,
    }


def live_pg_restore(
    database_url: str,
    dump: Path,
    *,
    clean: bool = False,
    confirmed: bool = False,
) -> dict[str, Any]:
    if not database_url.strip() or dump.is_symlink() or not dump.is_file():
        raise ValueError("database URL and a regular PostgreSQL dump are required")
    if not confirmed:
        raise ValueError("live restore requires explicit confirmation")
    command = ["pg_restore", "--exit-on-error", "--no-owner", "--dbname", database_url]
    if clean:
        command.extend(["--clean", "--if-exists"])
    command.append(str(dump))
    _run_postgres_command(command)
    return {"status": "PASS", "dump_sha256": _sha256(dump), "clean": clean}


def _restore_path(root: Path, entry: dict[str, Any]) -> Path:
    kind = entry.get("kind")
    relative = Path(str(entry.get("path", "")))
    if kind not in KINDS or relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"invalid manifest entry: {entry}")
    return root / kind / relative


def verify_restore(manifest: dict[str, Any], restore_root: Path) -> dict[str, Any]:
    failures: list[str] = []
    checked = 0
    if manifest.get("format") != FORMAT:
        failures.append("unsupported manifest format")
    if manifest.get("complete") is not True:
        failures.append("backup set is missing postgres, objects, or keys input")
    snapshot_id = manifest.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        failures.append("backup set snapshot_id is missing")
    entries = manifest.get("entries", [])
    if not isinstance(entries, list):
        failures.append("backup set entries must be a list")
        entries = []
    for entry in entries:
        if not isinstance(entry, dict):
            failures.append(f"invalid manifest entry: {entry}")
            continue
        if entry.get("snapshot_id") != snapshot_id:
            failures.append(f"snapshot_id mismatch: {entry}")
            continue
        try:
            target = _restore_path(restore_root, entry)
        except ValueError as exc:
            failures.append(str(exc))
            continue
        checked += 1
        if target.is_symlink() or not target.is_file():
            failures.append(f"missing: {target}")
            continue
        if target.stat().st_size != entry.get("size_bytes"):
            failures.append(f"size mismatch: {target}")
        if _sha256(target) != entry.get("sha256"):
            failures.append(f"sha256 mismatch: {target}")
    for kind in manifest.get("required_kinds", []):
        if kind not in KINDS:
            failures.append(f"invalid required kind: {kind}")
        elif not (restore_root / kind).is_dir():
            failures.append(f"missing required kind directory: {restore_root / str(kind)}")
    return {"ok": not failures, "checked": checked, "failures": failures}


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def measure_recovery(
    *,
    last_known_good: str | None = None,
    incident_at: str | None = None,
    restore_started: str | None = None,
    restore_completed: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "rpo_seconds": None,
        "rto_seconds": None,
        "rpo_gate": "UNMEASURED",
        "rto_gate": "UNMEASURED",
    }
    if last_known_good and incident_at:
        result["rpo_seconds"] = max(
            0.0, (_parse_time(incident_at) - _parse_time(last_known_good)).total_seconds()
        )
    if restore_started and restore_completed:
        result["rto_seconds"] = max(
            0.0,
            (_parse_time(restore_completed) - _parse_time(restore_started)).total_seconds(),
        )
    if result["rpo_seconds"] is not None:
        result["rpo_gate"] = "PASS" if result["rpo_seconds"] <= 86_400 else "FAILED"
    if result["rto_seconds"] is not None:
        result["rto_gate"] = "PASS" if result["rto_seconds"] <= 28_800 else "FAILED"
    result["measured"] = result["rpo_seconds"] is not None and result["rto_seconds"] is not None
    result["overall"] = (
        "FAILED"
        if "FAILED" in {result["rpo_gate"], result["rto_gate"]}
        else "PASS"
        if result["measured"]
        else "UNMEASURED"
    )
    return result


def _write_or_print(payload: dict[str, Any], output: Path | None, dry_run: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if output and not dry_run:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    snapshot = subparsers.add_parser("snapshot")
    snapshot.add_argument("--postgres", type=Path)
    snapshot.add_argument("--objects", type=Path)
    snapshot.add_argument("--keys", type=Path)
    snapshot.add_argument("--output", type=Path)
    snapshot.add_argument("--dry-run", action="store_true")
    restore = subparsers.add_parser("restore-verify")
    restore.add_argument("--manifest", type=Path, required=True)
    restore.add_argument("--restore-root", type=Path, required=True)
    measure = subparsers.add_parser("measure")
    measure.add_argument("--last-known-good")
    measure.add_argument("--incident-at")
    measure.add_argument("--restore-started")
    measure.add_argument("--restore-completed")
    live_snapshot = subparsers.add_parser("live-snapshot")
    live_snapshot.add_argument("--database-url", default=os.getenv("DATABASE_URL", ""))
    live_snapshot.add_argument("--objects", type=Path, required=True)
    live_snapshot.add_argument("--keys", type=Path, required=True)
    live_snapshot.add_argument("--output-dir", type=Path, required=True)
    live_snapshot.add_argument("--output", type=Path, required=True)
    live_restore = subparsers.add_parser("live-restore")
    live_restore.add_argument("--database-url", default=os.getenv("DATABASE_URL", ""))
    live_restore.add_argument("--dump", type=Path, required=True)
    live_restore.add_argument("--confirm", action="store_true")
    live_restore.add_argument("--clean", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "snapshot":
        if not any((args.postgres, args.objects, args.keys)):
            parser.error("snapshot needs at least one local input")
        _write_or_print(
            snapshot_metadata(postgres=args.postgres, objects=args.objects, keys=args.keys),
            args.output,
            args.dry_run,
        )
        return 0
    if args.command == "restore-verify":
        result = verify_restore(
            json.loads(args.manifest.read_text(encoding="utf-8")), args.restore_root
        )
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.command == "live-snapshot":
        snapshot_id = str(uuid4())
        dump = args.output_dir / f"postgres-{snapshot_id}.dump"
        live_pg_dump(args.database_url, dump, snapshot_id=snapshot_id)
        manifest = snapshot_metadata(
            postgres=dump,
            objects=args.objects,
            keys=args.keys,
            snapshot_id=snapshot_id,
        )
        _write_or_print(manifest, args.output, False)
        return 0
    if args.command == "live-restore":
        result = live_pg_restore(
            args.database_url,
            args.dump,
            clean=args.clean,
            confirmed=args.confirm,
        )
        _write_or_print(result, None, False)
        return 0
    _write_or_print(
        measure_recovery(
            last_known_good=args.last_known_good,
            incident_at=args.incident_at,
            restore_started=args.restore_started,
            restore_completed=args.restore_completed,
        ),
        None,
        False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
