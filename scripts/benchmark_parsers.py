#!/usr/bin/env python3
"""Run the K-SecProof Technical Alpha parser benchmark over a corpus."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path
from uuid import uuid4

from ksecproof.parsers import ParserRegistry
from ksecproof.safety import IngestError

TARGET_FILES = 45
TARGET_COMPOSITION = {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9}
MAX_CORPUS_BYTES = 2_000_000_000
MAX_RUN_SECONDS = 120.0
MAX_P95_DURATION_MS = 120_000.0
SUPPORTED_TYPES = {"hwp", "hwpx", "pdf", "malicious"}
TABLE_F1_THRESHOLDS = {"hwp": 0.98, "hwpx": 0.98, "pdf": 0.95}


def _manifest(path: Path | None) -> dict[str, dict[str, object]] | None:
    if path is None:
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    entries = payload.get("files", payload) if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise ValueError("manifest must be a JSON list or an object with a files list")
    result: dict[str, dict[str, object]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError("each manifest file needs a string path")
        relative = Path(entry["path"])
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            raise ValueError(f"manifest path must be relative and normalized: {entry['path']}")
        if entry["path"] in result:
            raise ValueError(f"duplicate manifest path: {entry['path']}")
        expected = dict(entry)
        kind = expected.get("expected_type", expected.get("type"))
        if kind is not None and kind not in SUPPORTED_TYPES:
            raise ValueError(f"unsupported expected_type: {kind}")
        result[entry["path"]] = expected
    return result


def _fixture_mode(path: Path | None) -> str:
    if path is None:
        return "unspecified"
    payload = json.loads(path.read_text(encoding="utf-8"))
    return (
        str(payload.get("fixture_mode", "unspecified"))
        if isinstance(payload, dict)
        else "unspecified"
    )


def _classify(path: Path, expected: dict[str, object]) -> str:
    value = expected.get("expected_type", expected.get("type"))
    if isinstance(value, str):
        return value
    suffix = path.suffix.lower().lstrip(".")
    return suffix if suffix in SUPPORTED_TYPES - {"malicious"} else "unknown"


def _files(corpus: Path, manifest: dict[str, dict[str, object]] | None) -> list[Path]:
    if manifest is not None:
        paths = []
        for relative in manifest:
            raw_candidate = corpus / relative
            if raw_candidate.is_symlink() or any(
                part.is_symlink() for part in raw_candidate.parents if part != corpus
            ):
                raise ValueError(f"manifest path is symlinked: {relative}")
            candidate = raw_candidate.resolve()
            if corpus.resolve() not in candidate.parents:
                raise ValueError(f"manifest path escapes corpus: {relative}")
            paths.append(candidate)
        return paths
    return sorted(
        path for path in corpus.rglob("*") if path.is_file() and not path.is_symlink()
    )


def _record(
    path: Path, corpus: Path, expected: dict[str, object], registry: ParserRegistry
) -> dict[str, object]:
    data = path.read_bytes()
    evidence_version_id = uuid4()
    durations = []
    hashes = []
    states = []
    warnings = []
    locator_total = 0
    locator_valid = 0
    critical_anchor_recall = None
    table_cell_f1 = None
    warning_levels = []
    error = None
    for _ in range(3):
        started = time.monotonic()
        try:
            artifact = registry.parse(
                data, evidence_version_id=evidence_version_id, file_name=path.name
            )
            states.append(artifact.state.value)
            warnings.extend(item.code for item in artifact.warnings)
            warning_levels.extend(item.severity.value for item in artifact.warnings)
            if artifact.ir:
                hashes.append(artifact.ir.canonical_hash)
                actual_text = "\n".join(block.normalized_text for block in artifact.ir.blocks)
                anchors = expected.get("critical_anchors")
                if isinstance(anchors, list) and anchors:
                    hits = sum(
                        str(anchor).casefold() in actual_text.casefold() for anchor in anchors
                    )
                    critical_anchor_recall = hits / len(anchors)
                expected_cells = expected.get("table_cells")
                if isinstance(expected_cells, list):
                    actual_cells = {
                        cell.normalized_text
                        for block in artifact.ir.blocks
                        if block.table
                        for cell in block.table.cells
                    }
                    wanted_cells = {str(cell) for cell in expected_cells}
                    true_positive = len(actual_cells & wanted_cells)
                    precision = true_positive / len(actual_cells) if actual_cells else 1.0
                    recall = true_positive / len(wanted_cells) if wanted_cells else 1.0
                    table_cell_f1 = (
                        2 * precision * recall / (precision + recall) if precision + recall else 1.0
                    )
                for block in artifact.ir.blocks:
                    if block.raw_text:
                        locator_total += 1
                        locator_valid += block.locator.points_to_source()
        except (IngestError, ValueError) as exc:
            states.append("FAILED")
            error = str(exc)
        finally:
            durations.append(round((time.monotonic() - started) * 1000, 3))
    return {
        "path": str(path.relative_to(corpus)),
        "expected_type": _classify(path, expected),
        "size_bytes": len(data),
        "parse_states": states,
        "state": states[0] if len(set(states)) == 1 else "FAILED",
        "warnings": sorted(set(warnings)),
        "warning_levels": sorted(set(warning_levels)),
        "canonical_hashes": hashes,
        "canonical_hash_repeatable": bool(hashes) and len(set(hashes)) == 1,
        "locator_coverage": {
            "valid": locator_valid // 3,
            "total": locator_total // 3,
            "ratio": (locator_valid / locator_total) if locator_total else None,
        },
        "critical_anchor_recall": critical_anchor_recall,
        "table_cell_f1": table_cell_f1,
        "duration_ms": durations,
        "p95_duration_ms": round(statistics.quantiles(durations, n=20, method="inclusive")[18], 3),
        "error": error,
        "expected": expected,
    }


def _gate(status: str, detail: str) -> dict[str, str]:
    return {"status": status, "detail": detail}


def _overall(gates: dict[str, dict[str, str]]) -> str:
    statuses = {item["status"] for item in gates.values()}
    if "FAIL" in statuses:
        return "FAILED"
    return "PASS" if statuses == {"PASS"} else "UNMEASURED"


def _exit_code(overall: str) -> int:
    return {"PASS": 0, "FAILED": 1, "UNMEASURED": 2}.get(overall, 1)


def run(corpus: Path, manifest_path: Path | None) -> dict[str, object]:
    corpus = corpus.resolve()
    if not corpus.is_dir():
        raise ValueError(f"corpus directory does not exist: {corpus}")
    manifest = _manifest(manifest_path)
    paths = _files(corpus, manifest)
    records = []
    started = time.monotonic()
    registry = ParserRegistry()
    for path in paths:
        try:
            records.append(
                _record(
                    path,
                    corpus,
                    (manifest or {}).get(str(path.relative_to(corpus)), {}),
                    registry,
                )
            )
        except OSError as exc:
            records.append(
                {"path": str(path.relative_to(corpus)), "state": "FAILED", "error": str(exc)}
            )
    elapsed = time.monotonic() - started
    total_bytes = sum(int(record.get("size_bytes", 0)) for record in records)
    complete = len(paths) == TARGET_FILES
    failed = sum(record.get("state") == "FAILED" for record in records)
    composition = {
        kind: sum(record.get("expected_type") == kind for record in records)
        for kind in TARGET_COMPOSITION
    }
    supported_records = [
        record for record in records if record.get("expected_type") in {"hwp", "hwpx", "pdf"}
    ]
    failed_supported = sum(record.get("state") == "FAILED" for record in supported_records)
    golden_records = [
        record for record in records if record.get("critical_anchor_recall") is not None
    ]
    table_records = [record for record in records if record.get("table_cell_f1") is not None]
    malicious_records = [
        record for record in records if record.get("expected_type") == "malicious"
    ]
    hash_repeatable_count = sum(
        bool(record.get("canonical_hash_repeatable")) for record in supported_records
    )
    locator_ok = all(
        record.get("state") == "PARSED"
        and (record.get("locator_coverage") or {}).get("ratio") == 1.0
        for record in supported_records
    )
    hash_ok = all(record.get("canonical_hash_repeatable") for record in supported_records)
    composition_ok = composition == TARGET_COMPOSITION
    corpus_ready = complete and composition_ok
    silent_omissions = sum(
        max(0, int(round((1.0 - float(record["critical_anchor_recall"])) * len(
            record.get("expected", {}).get("critical_anchors", [])
        ))))
        for record in golden_records
        if float(record["critical_anchor_recall"]) < 1.0
        and not set(record.get("warning_levels", [])) & {"ERROR", "FATAL"}
    )
    durations = [item for record in records for item in record.get("duration_ms", [])]
    p95 = (
        round(
            statistics.quantiles(durations, n=20, method="inclusive")[18],
            3,
        )
        if durations
        else None
    )
    gates = {
        "corpus_45_files": _gate(
            "PASS" if complete else "FAIL" if len(paths) > TARGET_FILES else "UNMEASURED",
            f"{len(paths)}/{TARGET_FILES} files exactly",
        ),
        "corpus_size_2gb": _gate(
            "PASS"
            if corpus_ready and total_bytes <= MAX_CORPUS_BYTES
            else ("UNMEASURED" if not complete else "FAIL"),
            f"{total_bytes} bytes / {MAX_CORPUS_BYTES} maximum",
        ),
        "corpus_composition": _gate(
            "PASS" if corpus_ready else "UNMEASURED" if not complete else "FAIL",
            f"{composition} / target {TARGET_COMPOSITION}",
        ),
        "run_time_120s": _gate(
            "PASS"
            if corpus_ready and elapsed <= MAX_RUN_SECONDS
            else ("UNMEASURED" if not complete else "FAIL"),
            f"{elapsed:.3f}s / {MAX_RUN_SECONDS:.0f}s maximum",
        ),
        "parse_failures": _gate(
            "PASS"
            if corpus_ready and failed_supported == 0
            else ("UNMEASURED" if not complete else "FAIL"),
            f"{failed_supported} failed supported records; "
            f"{failed} total including negative fixtures",
        ),
        "canonical_hash_3x": _gate(
            "PASS" if corpus_ready and hash_ok else ("UNMEASURED" if not complete else "FAIL"),
            (f"{hash_repeatable_count} / {len(supported_records)} supported records"),
        ),
        "locator_reverse_resolution": _gate(
            "PASS" if corpus_ready and locator_ok else ("UNMEASURED" if not complete else "FAIL"),
            "all parsed supported records must have 100% locator coverage",
        ),
        "critical_text_recall": _gate(
            "PASS"
            if corpus_ready
            and len(golden_records) == len(supported_records)
            and all(record.get("critical_anchor_recall") == 1.0 for record in golden_records)
            else ("UNMEASURED" if not complete else "FAIL"),
            "requires critical_anchors and 100% recall in every supported manifest entry",
        ),
        "critical_silent_omission_zero": _gate(
            "PASS" if corpus_ready and silent_omissions == 0 else (
                "UNMEASURED" if not complete else "FAIL"
            ),
            f"{silent_omissions} silent omissions",
        ),
        "table_cell_f1": _gate(
            "PASS"
            if corpus_ready
            and table_records
            and all(
                record.get("table_cell_f1", 0.0)
                >= TABLE_F1_THRESHOLDS.get(str(record.get("expected_type")), 1.0)
                for record in table_records
            )
            else ("UNMEASURED" if not complete or not table_records else "FAIL"),
            "requires table_cells golden references and HWP/HWPX >= .98, PDF >= .95",
        ),
        "malicious_warning_coverage": _gate(
            "PASS"
            if corpus_ready
            and malicious_records
            and all(
                record.get("state") == "FAILED" or record.get("warnings")
                for record in malicious_records
            )
            else ("UNMEASURED" if not complete else "FAIL"),
            "malicious/corrupt inputs must fail or emit a warning",
        ),
        "p95_duration": _gate(
            "PASS" if corpus_ready and p95 is not None and p95 <= MAX_P95_DURATION_MS else (
                "UNMEASURED" if not complete else "FAIL"
            ),
            f"{p95}ms / {MAX_P95_DURATION_MS:.0f}ms maximum"
            if p95 is not None
            else "requires the 45-file corpus",
        ),
    }
    return {
        "benchmark": "ksecproof-parser-technical-alpha",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus": {
            "directory": str(corpus),
            "manifest": str(manifest_path) if manifest_path else None,
            "fixture_mode": _fixture_mode(manifest_path),
            "file_count": len(paths),
            "total_bytes": total_bytes,
            "target_files": TARGET_FILES,
            "target_composition": TARGET_COMPOSITION,
            "composition": composition,
        },
        "records": records,
        "summary": {
            "elapsed_seconds": round(elapsed, 3),
            "p95_duration_ms": p95,
            "failed_records": failed,
        },
        "gates": gates,
        "overall": _overall(gates),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="directory containing benchmark inputs")
    parser.add_argument("--manifest", type=Path, help="optional JSON manifest with a files list")
    parser.add_argument("--output", type=Path, help="write the JSON result to this file")
    args = parser.parse_args()
    try:
        result = run(args.corpus, args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(output, end="")
    return _exit_code(result["overall"])


if __name__ == "__main__":
    sys.exit(main())
