"""One-shot parser worker entry point for an isolated container."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from uuid import UUID, uuid4

from .parsers import ParserRegistry
from .safety import MAX_FILE_BYTES, read_quarantined


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("--evidence-version-id", type=UUID)
    parser.add_argument("--file-name")
    args = parser.parse_args()
    if (
        args.source.is_symlink()
        or not args.source.is_file()
        or args.source.stat().st_size > MAX_FILE_BYTES
    ):
        parser.error("source must be a regular file within the size limit")
    data = read_quarantined(args.source)
    artifact = ParserRegistry().parse(
        data,
        evidence_version_id=args.evidence_version_id or uuid4(),
        file_name=Path(args.file_name or args.source.name).name,
    )
    sys.stdout.write(
        json.dumps(artifact.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)
    )
    sys.stdout.write("\n")
    return 0 if artifact.state.value == "PARSED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
