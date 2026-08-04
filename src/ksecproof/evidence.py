"""Verification of offline Rules MVP/Pilot evidence manifests."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .criteria_registry import verify_manifest_signature
from .pilot import PilotDataError, compute_metrics
from .schema_validation import SchemaValidationError, validate_schema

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
_PARSER_COMPOSITION = {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9}
_PARSER_EXPECTED_TYPES = frozenset(_PARSER_COMPOSITION)
_PARSER_GATES = {
    "corpus_45_files",
    "corpus_size_2gb",
    "corpus_composition",
    "run_time_120s",
    "parse_failures",
    "canonical_hash_3x",
    "locator_reverse_resolution",
    "critical_text_recall",
    "critical_silent_omission_zero",
    "table_cell_f1",
    "malicious_warning_coverage",
    "p95_duration",
}
_METRICS_FIELDS = {
    "schema",
    "records",
    "inter_rater",
    "verdict",
    "evidence_link",
    "missing_evidence",
    "operations",
    "parser",
    "security",
}
_GATE_REPORT_KINDS = {
    "security_test": {"av_fail_closed", "parser_egress_blocked", "acl_security", "supply_chain"},
    "offline_test": {"windows_installer", "air_gapped_lifecycle", "linux_bundle"},
    "recovery_test": {"restore", "audit_chain", "rpo", "rto"},
    "uat_test": {"e2e_scenarios", "user_training"},
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _has_symlink_between(root: Path, candidate: Path) -> bool:
    """Reject symlink components before resolving an artifact path."""
    current = candidate
    while current != root:
        if current.is_symlink():
            return True
        current = current.parent
    return root.is_symlink()


def _json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name} must be valid UTF-8 JSON") from exc


def _records(payload: object) -> list[Mapping[str, Any]]:
    values = payload.get("records") if isinstance(payload, Mapping) else payload
    if not isinstance(values, list) or not values or any(
        not isinstance(item, Mapping) for item in values
    ):
        raise ValueError("expert_labels must contain a non-empty records array")
    return values


def _at_most(value: object, limit: float) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value <= limit
    )


def _content_failures(
    kind: str,
    path: Path,
    *,
    expected_metrics: dict[str, Any] | None,
) -> list[str]:
    """Validate machine-generated evidence without interpreting human source files."""
    if kind in {"rights_ledger", "document_consent"}:
        return []
    try:
        payload = _json(path)
    except ValueError as exc:
        return [f"{kind} content invalid: {exc}"]

    if kind == "expert_labels":
        try:
            compute_metrics(_records(payload))
        except (KeyError, PilotDataError, TypeError, ValueError) as exc:
            return [f"expert_labels content invalid: {exc}"]
        return []

    if kind == "metrics":
        if not isinstance(payload, Mapping) or not _METRICS_FIELDS.issubset(payload):
            return ["metrics content is not a complete ksecproof-pilot-metrics-v1 report"]
        if payload.get("schema") != "ksecproof-pilot-metrics-v1":
            return ["metrics content has an unsupported schema"]
        try:
            validate_schema("pilot-metrics-v1.schema.json", payload)
        except SchemaValidationError as exc:
            return [f"metrics content does not satisfy its JSON Schema: {exc}"]
        if expected_metrics is not None and dict(payload) != expected_metrics:
            return ["metrics artifact does not match the metrics input used for readiness"]
        return []

    if kind == "parser_benchmark":
        if not isinstance(payload, Mapping):
            return ["parser_benchmark content must be an object"]
        corpus = payload.get("corpus")
        composition = corpus.get("composition") if isinstance(corpus, Mapping) else None
        gates = payload.get("gates")
        failures: list[str] = []
        if payload.get("benchmark") != "ksecproof-parser-technical-alpha":
            failures.append("parser_benchmark has an unsupported benchmark format")
        if payload.get("overall") != "PASS":
            failures.append("parser_benchmark overall must be PASS")
        if not isinstance(corpus, Mapping) or corpus.get("file_count") != 45:
            failures.append("parser_benchmark must contain exactly 45 files")
        if composition != _PARSER_COMPOSITION:
            failures.append("parser_benchmark composition must be 12/12/12/9")
        if not isinstance(corpus, Mapping) or corpus.get("fixture_mode") != "operator-supplied":
            failures.append("parser_benchmark must use an operator-supplied corpus")
        records = payload.get("records")
        if not isinstance(records, list) or len(records) != 45:
            failures.append("parser_benchmark must contain 45 per-file records")
        elif any(
            not isinstance(record, Mapping)
            or not {"path", "expected_type", "state", "duration_ms"}.issubset(record)
            for record in records
        ):
            failures.append(
                "parser_benchmark per-file records require path, expected_type, state, duration_ms"
            )
        else:
            counts = {kind: 0 for kind in _PARSER_COMPOSITION}
            paths: set[str] = set()
            source_manifest_hashes: dict[str, set[str]] = {}
            source_paths: set[tuple[str, str]] = set()
            for record in records:
                path_value = record["path"]
                if not isinstance(path_value, str) or not path_value.strip():
                    failures.append("parser_benchmark record path must be a non-empty string")
                elif path_value in paths:
                    failures.append(f"parser_benchmark record path is duplicated: {path_value}")
                else:
                    paths.add(path_value)
                expected_type = record["expected_type"]
                if expected_type not in _PARSER_EXPECTED_TYPES:
                    failures.append(
                        f"parser_benchmark record has unsupported expected_type: {expected_type}"
                    )
                else:
                    counts[expected_type] += 1
                    if expected_type in {"hwp", "hwpx", "pdf"}:
                        expected = record.get("expected")
                        if not isinstance(expected, Mapping):
                            failures.append(
                                "parser_benchmark supported records require source provenance"
                            )
                        else:
                            manifest_hash = expected.get("source_manifest_sha256")
                            bytes_hash = expected.get("source_bytes_sha256")
                            source_path = expected.get("source_path")
                            for field_name, value in (
                                ("source_manifest_sha256", manifest_hash),
                                ("source_bytes_sha256", bytes_hash),
                            ):
                                if (
                                    not isinstance(value, str)
                                    or len(value) != 64
                                    or any(char not in "0123456789abcdef" for char in value)
                                ):
                                    failures.append(
                                        f"parser_benchmark expected.{field_name} must be a SHA-256"
                                    )
                            if not isinstance(source_path, str) or not source_path.strip():
                                failures.append(
                                    "parser_benchmark expected.source_path must be non-empty"
                                )
                            else:
                                normalized_source_path = source_path.replace("\\", "/")
                                relative_source_path = Path(normalized_source_path)
                                if relative_source_path.is_absolute() or any(
                                    part in {"", ".", ".."}
                                    for part in relative_source_path.parts
                                ):
                                    failures.append(
                                        "parser_benchmark expected.source_path must be relative"
                                    )
                                else:
                                    source_key = (expected_type, normalized_source_path)
                                    if source_key in source_paths:
                                        failures.append(
                                            "parser_benchmark source_path is duplicated: "
                                            f"{normalized_source_path}"
                                        )
                                    source_paths.add(source_key)
                            if isinstance(manifest_hash, str) and len(manifest_hash) == 64:
                                source_manifest_hashes.setdefault(expected_type, set()).add(
                                    manifest_hash
                                )
                state = record["state"]
                if not isinstance(state, str) or not state.strip():
                    failures.append("parser_benchmark record state must be a non-empty string")
                duration_ms = record["duration_ms"]
                if (
                    isinstance(duration_ms, bool)
                    or not isinstance(duration_ms, (int, float))
                    or not math.isfinite(duration_ms)
                    or duration_ms < 0
                ):
                    failures.append(
                        "parser_benchmark record duration_ms must be a finite non-negative number"
                    )
            if counts != _PARSER_COMPOSITION:
                failures.append("parser_benchmark records do not match the declared composition")
            for expected_type, hashes in source_manifest_hashes.items():
                if len(hashes) != 1:
                    failures.append(
                        "parser_benchmark source_manifest_sha256 must be consistent for "
                        f"{expected_type}"
                    )
        if (
            not isinstance(gates, Mapping)
            or not _PARSER_GATES.issubset(gates)
            or not gates
            or any(
                not isinstance(gate, Mapping) or gate.get("status") != "PASS"
                for gate in gates.values()
            )
        ):
            failures.append("parser_benchmark must report PASS for every gate")
        return failures

    required_checks = _GATE_REPORT_KINDS.get(kind)
    if required_checks is None:
        return []
    if not isinstance(payload, Mapping):
        return [f"{kind} content must be an object"]
    failures = []
    if payload.get("format") != "ksecproof-evidence-gate-v1":
        failures.append(f"{kind} has an unsupported report format")
    if payload.get("kind") != kind:
        failures.append(f"{kind} report kind does not match its manifest kind")
    if payload.get("status") != "PASS":
        failures.append(f"{kind} status must be PASS")
    checks = payload.get("checks")
    if not isinstance(checks, Mapping) or any(
        checks.get(name) is not True for name in required_checks
    ):
        failures.append(f"{kind} must contain all required PASS checks")
    details = payload.get("details")
    if kind == "recovery_test":
        if (
            not isinstance(details, Mapping)
            or not _at_most(details.get("rpo_hours"), 24)
            or not _at_most(details.get("rto_hours"), 8)
        ):
            failures.append("recovery_test must prove RPO <= 24h and RTO <= 8h")
    if kind == "uat_test":
        if (
            not isinstance(details, Mapping)
            or isinstance(details.get("organizations"), bool)
            or not isinstance(details.get("organizations"), int)
            or details.get("organizations", 0) < 3
        ):
            failures.append("uat_test must cover at least three organizations")
    return failures


def verify_evidence_manifest(
    evidence: dict[str, Any],
    *,
    root: str | Path | None,
    stage: str,
    trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
    require_trusted_signature: bool = False,
    strict_content: bool = False,
    expected_metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify signed manifest metadata and every referenced artifact hash."""
    if stage not in REQUIRED_ARTIFACT_KINDS:
        raise ValueError("stage must be rules-mvp or pilot")
    if root is None:
        return {
            "status": "UNMEASURED",
            "message": "증적 루트가 지정되지 않았습니다.",
            "checked": 0,
            "failures": [],
        }
    raw_root = Path(root).absolute()
    root_path = raw_root.resolve()
    if raw_root.is_symlink() or not root_path.is_dir():
        return {
            "status": "FAIL",
            "message": "증적 루트가 일반 디렉터리가 아닙니다.",
            "checked": 0,
            "failures": [str(root)],
        }
    public_key = _embedded_public_key(evidence)
    signature = evidence.get("signature")
    trusted_key = (
        trusted_public_keys.get(str(signature.get("key_id", "")))
        if trusted_public_keys is not None and isinstance(signature, dict)
        else None
    )
    if trusted_public_keys is not None:
        signature_valid = bool(
            public_key
            and trusted_key
            and public_key.public_bytes_raw() == trusted_key.public_bytes_raw()
            and verify_manifest_signature(evidence, trusted_key)
        )
    elif require_trusted_signature:
        signature_valid = False
    else:
        signature_valid = bool(public_key) and verify_manifest_signature(evidence, public_key)
    failures = [] if signature_valid else ["evidence manifest signature is invalid or missing"]
    raw_artifacts = evidence.get("evidence_artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        return {
            "status": "UNMEASURED" if not failures else "FAIL",
            "message": "evidence_artifacts가 없습니다.",
            "checked": 0,
            "failures": failures or ["evidence_artifacts is required"],
            "signature_valid": signature_valid,
        }
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    seen_kinds: set[str] = set()
    artifact_paths: dict[str, list[Path]] = {}
    checked = 0
    for item in raw_artifacts:
        if not isinstance(item, dict):
            failures.append("artifact entry must be an object")
            continue
        artifact_id = str(item.get("artifact_id", ""))
        relative = item.get("path")
        expected = str(item.get("sha256", ""))
        kind = str(item.get("kind", ""))
        if not artifact_id or artifact_id in seen_ids:
            failures.append(f"duplicate or missing artifact_id: {artifact_id}")
            continue
        seen_ids.add(artifact_id)
        if not isinstance(relative, str) or not relative or not kind:
            failures.append(f"invalid artifact metadata: {artifact_id}")
            continue
        if relative in seen_paths:
            failures.append(f"duplicate artifact path: {relative}")
            continue
        seen_paths.add(relative)
        relative_path = Path(relative)
        if relative_path.is_absolute() or any(
            part in {"", ".", ".."} for part in relative_path.parts
        ):
            failures.append(f"artifact path must be relative and normalized: {relative}")
            continue
        raw_candidate = raw_root / relative
        candidate = raw_candidate.resolve()
        if not _inside(root_path, candidate) or _has_symlink_between(raw_root, raw_candidate):
            failures.append(f"artifact path escapes root or is symlinked: {relative}")
            continue
        if not candidate.is_file():
            failures.append(f"artifact is missing: {relative}")
            continue
        if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
            failures.append(f"invalid sha256: {artifact_id}")
            continue
        actual = _sha256(candidate)
        checked += 1
        seen_kinds.add(kind)
        artifact_paths.setdefault(kind, []).append(candidate)
        if actual != expected:
            failures.append(f"sha256 mismatch: {artifact_id}")
    content_checks: dict[str, list[str]] = {}
    if strict_content:
        for kind, paths in artifact_paths.items():
            for path in paths:
                errors = _content_failures(
                    kind,
                    path,
                    expected_metrics=expected_metrics,
                )
                content_checks[str(path.relative_to(root_path))] = errors
                failures.extend(f"{path.name}: {error}" for error in errors)
        expert_paths = artifact_paths.get("expert_labels", [])
        metrics_paths = artifact_paths.get("metrics", [])
        for kind, paths in {
            "expert_labels": expert_paths,
            "metrics": metrics_paths,
        }.items():
            if len(paths) > 1:
                failures.append(f"strict evidence requires one {kind} artifact")
        if len(expert_paths) == 1 and len(metrics_paths) == 1:
            try:
                generated_metrics = compute_metrics(_records(_json(expert_paths[0])))
                artifact_metrics = _json(metrics_paths[0])
            except (PilotDataError, TypeError, ValueError):
                # The individual content checks already report malformed JSON or labels.
                pass
            else:
                if not isinstance(artifact_metrics, Mapping) or (
                    dict(artifact_metrics) != generated_metrics
                ):
                    failures.append(
                        "metrics artifact does not match metrics computed from expert_labels"
                    )
    missing_kinds = sorted(REQUIRED_ARTIFACT_KINDS[stage] - seen_kinds)
    failures.extend(f"missing required artifact kind: {kind}" for kind in missing_kinds)
    return {
        "status": "PASS" if not failures else "FAIL",
        "message": "서명된 증적 매니페스트와 파일 hash가 검증되었습니다."
        if not failures
        else "증적 매니페스트 검증에 실패했습니다.",
        "checked": checked,
        "required_kinds": sorted(REQUIRED_ARTIFACT_KINDS[stage]),
        "present_kinds": sorted(seen_kinds),
        "missing_kinds": missing_kinds,
        "signature_valid": signature_valid,
        "content_checks": content_checks,
        "failures": failures,
    }


def _embedded_public_key(evidence: dict[str, Any]) -> Ed25519PublicKey | None:
    """Return the embedded key or a deliberately invalid key for fail-closed checks."""
    signature = evidence.get("signature")
    if not isinstance(signature, dict):
        return None
    try:
        import base64

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        return Ed25519PublicKey.from_public_bytes(
            base64.b64decode(signature["public_key"], validate=True)
        )
    except (KeyError, TypeError, ValueError):
        return None
