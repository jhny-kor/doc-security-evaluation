#!/usr/bin/env python3
"""Verify locally supplied parser artifacts against the immutable lock contract."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_file(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def _locked_package_tokens(lock: dict[str, Any]) -> list[tuple[str, str, str]]:
    result = []
    for candidate in lock.get("candidates", []):
        if not isinstance(candidate, dict):
            continue
        adapter_id = str(candidate.get("adapter_id", ""))
        upstream = str(candidate.get("upstream", ""))
        version = str(candidate.get("candidate_version", ""))
        token = upstream.rsplit("/", 1)[-1].casefold()
        if adapter_id and token and version:
            result.append((adapter_id, token, version))
    return result


def _evidence_content_failures(
    lock: dict[str, Any], kind: str, path: Path
) -> list[dict[str, str]]:
    """Reject hash-matched placeholder evidence before parser admission."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [{"kind": f"{kind}_content", "status": "FAILED", "detail": str(exc)}]
    if not raw.strip():
        return [{"kind": f"{kind}_content", "status": "FAILED", "detail": "evidence is empty"}]
    packages = _locked_package_tokens(lock)
    if kind == "license_notice":
        text = raw.decode("utf-8", errors="replace").casefold()
        missing = [token for _, token, _ in packages if token not in text]
        if missing:
            return [
                {
                    "kind": "license_notice_content",
                    "status": "FAILED",
                    "detail": "missing locked package names: " + ", ".join(missing),
                }
            ]
        return [
            {
                "kind": "license_notice_content",
                "status": "PASS",
                "detail": "package names present",
            }
        ]
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [{"kind": f"{kind}_content", "status": "FAILED", "detail": f"invalid JSON: {exc}"}]
    if not isinstance(payload, dict):
        return [{"kind": f"{kind}_content", "status": "FAILED", "detail": "JSON object required"}]
    if kind == "sbom":
        rows = (
            payload.get("components")
            if payload.get("bomFormat") == "CycloneDX"
            else payload.get("packages")
        )
        if not isinstance(rows, list) or not rows:
            return [
                {
                    "kind": "sbom_content",
                    "status": "FAILED",
                    "detail": "SBOM components/packages are required",
                }
            ]
        encoded_rows = json.dumps(rows, ensure_ascii=False, sort_keys=True).casefold()
        missing = [
            f"{token}@{version}"
            for _, token, version in packages
            if token not in encoded_rows or version not in encoded_rows
        ]
        if missing:
            return [
                {
                    "kind": "sbom_content",
                    "status": "FAILED",
                    "detail": "missing locked packages: " + ", ".join(missing),
                }
            ]
        return [{"kind": "sbom_content", "status": "PASS", "detail": "locked packages present"}]
    if kind == "vulnerability_scan":
        status = payload.get("status", payload.get("overall"))
        adapters = payload.get("scanned_adapters")
        if status not in {"PASS", "CLEAN", "OK"} or not isinstance(adapters, list):
            return [
                {
                    "kind": "vulnerability_scan_content",
                    "status": "FAILED",
                    "detail": "PASS status and scanned_adapters are required",
                }
            ]
        missing = [
            adapter_id
            for adapter_id, _, _ in packages
            if adapter_id not in {str(item) for item in adapters}
        ]
        if missing:
            return [
                {
                    "kind": "vulnerability_scan_content",
                    "status": "FAILED",
                    "detail": "unscanned locked adapters: " + ", ".join(missing),
                }
            ]
        return [
            {
                "kind": "vulnerability_scan_content",
                "status": "PASS",
                "detail": "all locked adapters scanned",
            }
        ]
    return []


def _evidence_result(
    lock: dict[str, Any],
    admission_path: Path | None,
    evidence: dict[str, Path],
) -> tuple[str, list[dict[str, str]]]:
    """Verify the human-reviewed admission manifest and its immutable evidence."""
    if admission_path is None:
        return "UNMEASURED", [
            {"kind": "admission", "status": "MISSING", "detail": "--admission is required"}
        ]
    if not _regular_file(admission_path):
        return "FAILED", [
            {"kind": "admission", "status": "FAILED", "detail": "admission is not a regular file"}
        ]
    try:
        admission = json.loads(admission_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return "FAILED", [
            {"kind": "admission", "status": "FAILED", "detail": f"invalid admission JSON: {exc}"}
        ]
    if not isinstance(admission, dict):
        return "FAILED", [
            {"kind": "admission", "status": "FAILED", "detail": "admission must be a JSON object"}
        ]
    if admission.get("format") != "ksecproof-parser-admission-v1":
        return "FAILED", [
            {"kind": "admission", "status": "FAILED", "detail": "unsupported admission format"}
        ]

    checks: list[dict[str, str]] = []
    expected_commits = {
        str(candidate["adapter_id"]): str(candidate["source_commit"])
        for candidate in lock.get("candidates", [])
        if candidate.get("source_commit")
    }
    submitted_commits = admission.get("source_commits", {})
    if not isinstance(submitted_commits, dict):
        submitted_commits = {}
    for adapter_id, expected in expected_commits.items():
        actual = submitted_commits.get(adapter_id)
        status = "PASS" if actual == expected else "FAILED"
        checks.append(
            {
                "kind": f"source_commit:{adapter_id}",
                "status": status,
                "detail": expected if status == "PASS" else f"expected {expected}, got {actual!r}",
            }
        )

    expected_containers = {
        str(candidate["adapter_id"]): str(candidate["container_digest"])
        for candidate in lock.get("candidates", [])
        if candidate.get("container_digest")
    }
    submitted_containers = admission.get("container_digests", {})
    if not isinstance(submitted_containers, dict):
        submitted_containers = {}
    for adapter_id, expected in expected_containers.items():
        actual = submitted_containers.get(adapter_id)
        checks.append(
            {
                "kind": f"container_digest:{adapter_id}",
                "status": "PASS" if actual == expected else "FAILED",
                "detail": expected
                if actual == expected
                else f"expected {expected}, got {actual!r}",
            }
        )

    admission_contract = lock.get("admission", {})
    required = admission_contract.get("required_evidence", [])
    if not required:
        return "FAILED", checks + [
            {
                "kind": "admission_contract",
                "status": "FAILED",
                "detail": "lock admission.required_evidence is missing",
            }
        ]
    recorded = admission.get("evidence", {})
    for kind in required:
        path = evidence.get(str(kind))
        record = recorded.get(kind, {}) if isinstance(recorded, dict) else {}
        expected = record.get("sha256") if isinstance(record, dict) else None
        if path is None or expected is None:
            checks.append(
                {
                    "kind": str(kind),
                    "status": "MISSING",
                    "detail": "evidence file and recorded sha256 are required",
                }
            )
            continue
        if not _regular_file(path):
            checks.append(
                {"kind": str(kind), "status": "FAILED", "detail": "evidence is not a regular file"}
            )
            continue
        actual = _digest(path)
        status = "PASS" if actual == expected and record.get("status") == "PASS" else "FAILED"
        detail = (
            actual
            if status == "PASS"
            else f"expected {expected}, actual {actual}, status {record.get('status')!r}"
        )
        checks.append({"kind": str(kind), "status": status, "detail": detail})

        if status == "PASS" and kind in {"license_notice", "sbom", "vulnerability_scan"}:
            checks.extend(_evidence_content_failures(lock, str(kind), path))

        if kind == "benchmark_result" and status == "PASS":
            try:
                benchmark = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": f"invalid benchmark JSON: {exc}",
                    }
                )
                continue
            corpus = benchmark.get("corpus", {})
            target_composition = {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9}
            if (
                benchmark.get("benchmark") != "ksecproof-parser-technical-alpha"
                or corpus.get("file_count") != 45
                or corpus.get("composition") != target_composition
            ):
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": "benchmark must be the complete 45-file 12/12/12/9 result",
                    }
                )
                continue
            if corpus.get("fixture_mode") != "operator-supplied":
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": (
                            "Rules MVP admission requires an operator-supplied "
                            "45-file corpus"
                        ),
                    }
                )
                continue
            gates = benchmark.get("gates", {})
            shadow_issues = [
                str(record.get("path"))
                for record in benchmark.get("records", [])
                if set(record.get("warnings", []))
                & {"SHADOW_PARSER_UNAVAILABLE", "SHADOW_PARSER_FAILED", "PARSER_OUTPUT_DIVERGENCE"}
            ]
            shadow_adapters = admission_contract.get("shadow_adapters", [])
            if (
                benchmark.get("overall") != "PASS"
                or not gates
                or any(item.get("status") != "PASS" for item in gates.values())
            ):
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": "all benchmark gates must be PASS",
                    }
                )
            elif shadow_issues:
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": f"shadow parser issue for {len(shadow_issues)} records",
                    }
                )
            elif not shadow_adapters:
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "FAILED",
                        "detail": "lock does not declare required shadow adapters",
                    }
                )
            else:
                provenance_missing = [
                    str(record.get("path"))
                    for record in benchmark.get("records", [])
                    if record.get("expected_type") in {"hwp", "hwpx", "pdf"}
                    and not {
                        "source_manifest_sha256",
                        "source_bytes_sha256",
                    }.issubset(record.get("expected", {}))
                ]
                if provenance_missing:
                    checks.append(
                        {
                            "kind": "benchmark_result_content",
                            "status": "FAILED",
                            "detail": (
                                "missing source provenance for "
                                f"{len(provenance_missing)} records"
                            ),
                        }
                    )
                    continue
                checks.append(
                    {
                        "kind": "benchmark_result_content",
                        "status": "PASS",
                        "detail": f"shadow adapters required: {', '.join(shadow_adapters)}",
                    }
                )

    overall = (
        "FAILED" if any(item["status"] in {"FAILED", "MISSING"} for item in checks) else "PASS"
    )
    return overall, checks


def verify_lock(
    lock: dict,
    artifacts: dict[str, Path],
    *,
    require_pinned: bool = False,
    admission: Path | None = None,
    evidence: dict[str, Path] | None = None,
) -> dict:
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
        elif not _regular_file(path):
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
    admission_overall, admission_results = _evidence_result(lock, admission, evidence or {})
    if require_pinned and admission_overall != "PASS":
        overall = "FAILED"
    elif admission is not None and admission_overall == "FAILED":
        overall = "FAILED"
    elif admission_overall == "UNMEASURED" and overall == "PASS":
        overall = "UNMEASURED"
    return {
        "format": "ksecproof-parser-lock-verification-v1",
        "lock_status": lock.get("status"),
        "overall": overall,
        "results": results,
        "admission": {"overall": admission_overall, "results": admission_results},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("docs/parser-lock.json"))
    parser.add_argument("--artifact", action="append", default=[], metavar="ADAPTER=PATH")
    parser.add_argument(
        "--admission", type=Path, metavar="PATH", help="reviewed admission manifest JSON"
    )
    parser.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="KIND=PATH",
        help="admission evidence file (license_notice, sbom, vulnerability_scan, benchmark_result)",
    )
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
    evidence: dict[str, Path] = {}
    for item in args.evidence:
        try:
            kind, path = item.split("=", 1)
        except ValueError:
            parser.error("--evidence must use KIND=PATH")
        evidence[kind] = Path(path)
    result = verify_lock(
        lock,
        artifacts,
        require_pinned=args.require_pinned,
        admission=args.admission,
        evidence=evidence,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if result["overall"] == "FAILED":
        return 1
    return 0 if result["overall"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
