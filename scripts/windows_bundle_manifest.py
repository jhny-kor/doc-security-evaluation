#!/usr/bin/env python3
"""Hash a built Windows folder without including generated metadata in itself."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
from pathlib import Path


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def source_revision(root: Path) -> str | None:
    try:
        return (
            subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            )
            .stdout.strip()
        )
    except (OSError, subprocess.CalledProcessError):
        return None


def _contains_symlink(root: Path) -> str | None:
    if root.is_symlink():
        return str(root)
    for path in root.rglob("*"):
        if path.is_symlink():
            return str(path)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    output = args.output.resolve()
    if not root.is_dir():
        parser.error(f"built application folder does not exist: {root}")
    symlink = _contains_symlink(root)
    if symlink:
        parser.error(f"built application folder contains a symlink: {symlink}")
    try:
        output.relative_to(root)
    except ValueError:
        pass
    else:
        parser.error("manifest output must not be inside the application folder")
    output.mkdir(parents=True, exist_ok=True)
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        entries.append(
            {
                "path": str(path.relative_to(root)).replace("\\", "/"),
                "sha256": digest(path),
                "size": path.stat().st_size,
            }
        )
    manifest = {
        "format": "ksecproof-windows-bundle-v1",
        "application": "K-SecProof",
        "status": "TECHNICAL_ALPHA_ONLY",
        "target": "windows-x86_64",
        "builder_machine": platform.machine(),
        "source_revision": source_revision(Path.cwd()),
        "internet_required_at_runtime": False,
        "data_root": "%LOCALAPPDATA%\\K-SecProof",
        "artifacts": entries,
        "external_configuration": [
            "KSECPROOF_AV_COMMAND",
            "KSECPROOF_RHWP_COMMAND",
            "KSECPROOF_RHWP_SHADOW_COMMAND",
            "KSECPROOF_KORDOC_PDF_SHADOW_COMMAND",
            "KSECPROOF_KORDOC_PACKAGE",
            "KSECPROOF_RHWP_UPSTREAM_COMMIT",
            "KSECPROOF_RHWP_ARTIFACT_SHA256",
            "KSECPROOF_KORDOC_UPSTREAM_COMMIT",
            "KSECPROOF_KORDOC_ARTIFACT_SHA256",
            "KSECPROOF_OCR_ENABLED",
            "KSECPROOF_OCR_LANG",
            "KSECPROOF_OCR_TESSERACT",
            "KSECPROOF_OCR_PDFTOPPM",
            "KSECPROOF_OCR_TESSDATA_PREFIX",
            "KSECPROOF_OCR_DPI",
            "KSECPROOF_OCR_PSM",
            "KSECPROOF_OCR_PAGE_TIMEOUT_SECONDS",
            "KSECPROOF_OCR_TOTAL_TIMEOUT_SECONDS",
            "KSECPROOF_OCR_CONFIDENCE_THRESHOLD",
            "KSECPROOF_OCR_ENGINE_VERSION",
        ],
        "known_boundaries": [
            (
                "HWP 5.x text and table extraction is bundled with the native OLE/record "
                "parser; an optional shadow parser is only a cross-check."
            ),
            (
                "Scanned PDFs can use the bundled offline Tesseract/Poppler OCR when the "
                "approved runtime/ocr tools and Korean language data are present; OCR-derived "
                "text remains a manual-review result."
            ),
            (
                "Bundled NIS 2026 and ISMS-P packs are source-derived DRAFT "
                "Technical Alpha mappings, not official standards or certification decisions."
            ),
        ],
    }
    (output / "bundle-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output / "SHA256SUMS").write_text(
        "".join(f"{item['sha256']}  {item['path']}\n" for item in entries), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
