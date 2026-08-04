#!/usr/bin/env python3
"""Build an unsigned Rules MVP/Pilot evidence manifest from operator files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

REQUIRED_ARTIFACT_KINDS = {
    "rules-mvp": frozenset(
        {"rights_ledger", "document_consent", "expert_labels", "parser_benchmark", "metrics"}
    ),
    "pilot": frozenset(
        {
            "rights_ledger",
            "document_consent",
            "expert_labels",
            "parser_benchmark",
            "metrics",
            "security_test",
            "offline_test",
            "recovery_test",
            "uat_test",
        }
    ),
}
_KIND = re.compile(r"^[a-z][a-z0-9_-]*$")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _has_symlink_between(root: Path, candidate: Path) -> bool:
    current = candidate
    while current != root:
        if current.is_symlink():
            return True
        current = current.parent
    return root.is_symlink()


def _artifact_path(root: Path, value: str) -> tuple[str, Path]:
    raw = Path(value)
    if any(part in {"", ".", ".."} for part in raw.parts):
        raise ValueError(f"artifact path must be normalized: {value}")
    candidate = raw if raw.is_absolute() else root / raw
    if _has_symlink_between(root, candidate):
        raise ValueError(f"artifact path is symlinked: {value}")
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    try:
        relative = resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"artifact path escapes evidence root: {value}") from exc
    if any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError(f"artifact path must be normalized: {value}")
    if not resolved_candidate.is_file():
        raise ValueError(f"artifact is not a regular file: {value}")
    return relative.as_posix(), resolved_candidate


def _load_metadata(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"metadata must be valid UTF-8 JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise ValueError("metadata must be a JSON object")
    if "signature" in payload or "evidence_artifacts" in payload:
        raise ValueError("metadata must not contain signature or evidence_artifacts")
    for section in ("materials", "experts", "parser", "security", "offline", "recovery", "uat"):
        if not isinstance(payload.get(section), dict):
            raise ValueError(f"metadata.{section} must be a JSON object")
    return payload


def _artifact_spec(value: str) -> tuple[str, str]:
    kind, separator, path = value.partition("=")
    kind = kind.strip()
    path = path.strip()
    if not separator or not _KIND.fullmatch(kind) or not path:
        raise ValueError("artifact must use KIND=PATH with a lowercase kind")
    return kind, path


def build_manifest(
    *,
    stage: str,
    root: Path,
    metadata: dict[str, Any],
    artifact_specs: list[str],
) -> dict[str, Any]:
    if stage not in REQUIRED_ARTIFACT_KINDS:
        raise ValueError("stage must be rules-mvp or pilot")
    root = root.absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("evidence root must be a normal directory")
    artifacts: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    seen_kinds: set[str] = set()
    by_kind: dict[str, int] = {}
    for spec in artifact_specs:
        kind, source = _artifact_spec(spec)
        relative, path = _artifact_path(root, source)
        if relative in seen_paths:
            raise ValueError(f"duplicate artifact path: {relative}")
        seen_paths.add(relative)
        seen_kinds.add(kind)
        by_kind[kind] = by_kind.get(kind, 0) + 1
        artifacts.append(
            {
                "artifact_id": f"{kind}-{by_kind[kind]:03d}",
                "kind": kind,
                "path": relative,
                "sha256": _sha256(path),
            }
        )
    missing = sorted(REQUIRED_ARTIFACT_KINDS[stage] - seen_kinds)
    if missing:
        raise ValueError("missing required artifact kinds: " + ", ".join(missing))
    manifest = dict(metadata)
    manifest["schema"] = "ksecproof-pilot-evidence-v1"
    manifest["evidence_artifacts"] = artifacts
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=tuple(REQUIRED_ARTIFACT_KINDS), default="rules-mvp")
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument(
        "--artifact",
        action="append",
        required=True,
        metavar="KIND=PATH",
        help="artifact path relative to --evidence-root (repeat for each file)",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        manifest = build_manifest(
            stage=args.stage,
            root=args.evidence_root,
            metadata=_load_metadata(args.metadata),
            artifact_specs=args.artifact,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"prepared unsigned {args.output} ({len(manifest['evidence_artifacts'])} artifacts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
