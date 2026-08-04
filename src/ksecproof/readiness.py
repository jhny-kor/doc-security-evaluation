"""Fail-closed Rules MVP and Pilot release readiness checks."""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .criteria_registry import assess_pack, trusted_public_keys_from_env
from .evidence import verify_evidence_manifest
from .schema_validation import SchemaValidationError, schema_errors

PASS = "PASS"
FAIL = "FAIL"
UNMEASURED = "UNMEASURED"
REQUIRED_CRITERIA_PACK_IDS = frozenset(
    {"org.ksecproof.nis-cybersecurity-2026", "org.ksecproof.isms-p-latest"}
)


def _status(statuses: list[str]) -> str:
    if FAIL in statuses:
        return FAIL
    if UNMEASURED in statuses:
        return UNMEASURED
    return PASS


def _gate(name: str, status: str, message: str, **values: Any) -> dict[str, Any]:
    return {"gate": name, "status": status, "message": message, **values}


def _required_count(data: dict[str, Any], key: str, minimum: int, label: str) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        return _gate(label, UNMEASURED, f"{key} 증거가 없습니다.", required=minimum)
    if isinstance(value, bool) or not isinstance(value, int):
        return _gate(label, FAIL, f"{key}가 숫자가 아닙니다.", value=value, required=minimum)
    count = value
    status = PASS if count >= minimum else FAIL
    return _gate(label, status, f"{key}: {count}/{minimum}", value=count, required=minimum)


def _required_true(data: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    if key not in data:
        return _gate(label, UNMEASURED, f"{key} 증거가 없습니다.")
    status = PASS if data[key] is True else FAIL
    return _gate(label, status, f"{key}: {data[key]}", value=data[key])


def _numeric(
    data: dict[str, Any],
    key: str,
    label: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        return _gate(label, UNMEASURED, f"{key} 측정값이 없습니다.")
    if isinstance(value, bool):
        return _gate(label, FAIL, f"{key}가 숫자가 아닙니다.", value=value)
    try:
        number = float(value)
    except (TypeError, ValueError):
        return _gate(label, FAIL, f"{key}가 숫자가 아닙니다.", value=value)
    if not math.isfinite(number):
        return _gate(label, FAIL, f"{key}가 유한한 숫자가 아닙니다.", value=value)
    passed = (minimum is None or number >= minimum) and (maximum is None or number <= maximum)
    target = f"{minimum} 이상" if minimum is not None else f"{maximum} 이하"
    return _gate(label, PASS if passed else FAIL, f"{key}: {number} ({target})", value=number)


def check_criteria_pack(
    path: str | Path,
    *,
    scope: str,
    trusted_public_keys: dict[str, Any] | None = None,
    require_trusted_signature: bool = False,
) -> dict[str, Any]:
    pack_path = Path(path)
    if not pack_path.is_file():
        return _gate(
            "criteria_pack", UNMEASURED, "기준팩 파일이 없습니다.", path=str(pack_path.resolve())
    )
    try:
        manifest = json.loads(pack_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("criteria pack must be a JSON object")
        governance = assess_pack(
            manifest,
            development=False,
            trusted_public_keys=trusted_public_keys,
            require_trusted_signature=require_trusted_signature,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return _gate(
            "criteria_pack", FAIL, f"기준팩을 검증할 수 없습니다: {exc}", path=str(pack_path)
        )
    approval = manifest.get("rights", {}).get("approval", {})
    approved_scope = str(approval.get("scope", "")) if isinstance(approval, dict) else ""
    scope_ok = approved_scope in {scope, "RULES_MVP_AND_PILOT", "PILOT_RELEASE"}
    if not governance.valid or not governance.activation_allowed:
        return _gate(
            "criteria_pack",
            FAIL,
            "서명·권리·호환성 또는 APPROVED 활성화 게이트를 통과하지 못했습니다.",
            path=str(pack_path.resolve()),
            pack_id=manifest.get("pack_id"),
            version=manifest.get("version"),
            governance_errors=list(governance.errors),
        )
    if not scope_ok:
        return _gate(
            "criteria_pack",
            FAIL,
            "승인 범위가 Rules MVP/Pilot이 아닙니다.",
            path=str(pack_path.resolve()),
            approval_scope=approved_scope,
        )
    return _gate(
        "criteria_pack",
        PASS,
        "서명된 APPROVED 기준팩입니다.",
        path=str(pack_path.resolve()),
        pack_id=manifest.get("pack_id"),
        version=manifest.get("version"),
        approval_scope=approved_scope,
    )


def _metrics_gates(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    sections = {
        name: metrics.get(name, {})
        for name in (
            "inter_rater",
            "verdict",
            "evidence_link",
            "missing_evidence",
            "operations",
            "parser",
            "security",
        )
    }
    if any(not isinstance(value, dict) for value in sections.values()):
        raise ValueError("metrics sections must be JSON objects")
    inter_rater = sections["inter_rater"]
    verdict = sections["verdict"]
    evidence = sections["evidence_link"]
    missing = sections["missing_evidence"]
    operations = sections["operations"]
    parser = sections["parser"]
    security = sections["security"]
    return [
        _numeric(inter_rater, "cohen_kappa", "kappa", minimum=0.70, maximum=1.0),
        _numeric(parser, "m01_parse_success_rate", "M-01", minimum=0.95, maximum=1.0),
        _numeric(parser, "m03_locator_valid_rate", "M-03", minimum=1.0, maximum=1.0),
        _numeric(evidence, "precision", "M-04", minimum=0.90, maximum=1.0),
        _numeric(evidence, "recall", "M-05", minimum=0.85, maximum=1.0),
        _numeric(verdict, "macro_f1", "M-06", minimum=0.0, maximum=1.0),
        _numeric(
            verdict,
            "dangerous_false_compliant_rate",
            "M-07",
            minimum=0.0,
            maximum=0.02,
        ),
        _numeric(missing, "recall", "M-08", minimum=0.90, maximum=1.0),
        _numeric(operations, "manual_review_rate", "M-09", minimum=0.0, maximum=0.25),
        _numeric(operations, "override_rate", "M-10", minimum=0.0, maximum=1.0),
        _numeric(operations, "time_reduction", "M-11", minimum=0.30, maximum=1.0),
        _numeric(parser, "m02_critical_silent_omissions", "M-02", maximum=0.0),
        _numeric(security, "external_egress_attempts", "M-12", maximum=0.0),
    ]


def _metrics_summary(metrics: dict[str, Any], *, pilot: bool) -> dict[str, Any]:
    if metrics:
        try:
            errors = schema_errors("pilot-metrics-v1.schema.json", metrics)
        except SchemaValidationError as exc:
            return _gate("metrics", FAIL, str(exc), schema_errors=[str(exc)], metrics=[])
        if errors:
            return _gate(
                "metrics",
                FAIL,
                "측정 지표가 JSON Schema를 통과하지 못했습니다.",
                schema_errors=errors,
                metrics=[],
            )
    gates = _metrics_gates(metrics)
    selected = gates if pilot else [gates[index] for index in (0, 1, 2, 10)]
    status = _status([item["status"] for item in selected])
    message = {
        PASS: "측정 지표가 출시 기준을 충족했습니다.",
        FAIL: "측정 지표가 출시 기준을 충족하지 못했습니다.",
        UNMEASURED: "측정 지표가 없습니다.",
    }[status]
    return {
        "gate": "metrics",
        "status": status,
        "message": message,
        "metrics": gates,
    }


def check_readiness(
    *,
    evidence: dict[str, Any],
    pack_paths: list[str | Path],
    metrics: dict[str, Any] | None = None,
    stage: str = "pilot",
    evidence_root: str | Path | None = None,
    require_artifacts: bool = False,
) -> dict[str, Any]:
    """Evaluate supplied release evidence without inventing missing evidence."""
    if stage not in {"rules-mvp", "pilot"}:
        raise ValueError("stage must be rules-mvp or pilot")
    if not isinstance(evidence, dict):
        raise ValueError("evidence must be a JSON object")
    if metrics is not None and not isinstance(metrics, dict):
        raise ValueError("metrics must be a JSON object")
    metrics = metrics or {}
    def section(name: str) -> dict[str, Any]:
        value = evidence.get(name, {})
        if not isinstance(value, dict):
            raise ValueError(f"evidence.{name} must be a JSON object")
        return value

    materials = section("materials")
    experts = section("experts")
    parser = section("parser")
    security = section("security")
    offline = section("offline")
    recovery = section("recovery")
    uat = section("uat")
    evidence_artifacts = (
        verify_evidence_manifest(
            evidence,
            root=evidence_root,
            stage=stage,
            trusted_public_keys=(
                trusted_public_keys_from_env("KSECPROOF_TRUSTED_EVIDENCE_KEYS_JSON")
                if require_artifacts
                else None
            ),
            require_trusted_signature=require_artifacts,
            strict_content=require_artifacts,
            expected_metrics=metrics,
        )
        if require_artifacts
        else _gate("evidence_artifacts", "UNMEASURED", "strict 증적 검증이 활성화되지 않았습니다.")
    )

    pack_scope = "RULES_MVP" if stage == "rules-mvp" else "PILOT_RELEASE"
    criteria_keys = (
        trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
        if require_artifacts
        else None
    )
    criteria = [
        check_criteria_pack(
            path,
            scope=pack_scope,
            trusted_public_keys=criteria_keys,
            require_trusted_signature=require_artifacts,
        )
        for path in pack_paths
    ]
    known_pack_ids = {
        str(item.get("pack_id")) for item in criteria if item.get("pack_id")
    }
    missing_pack_ids = sorted(REQUIRED_CRITERIA_PACK_IDS - known_pack_ids)
    criteria_status = FAIL if missing_pack_ids else _status([item["status"] for item in criteria])
    criteria_gate = _gate(
        "criteria_packs",
        criteria_status,
        (
            "모든 실행 기준팩이 승인되었습니다."
            if criteria_status == PASS
            else (
                "필수 평가 트랙 기준팩이 없습니다."
                if missing_pack_ids
                else (
                    "실행 기준팩이 없습니다."
                    if not criteria
                    else "등록된 기준팩이 승인·서명·권리·호환성 게이트를 통과하지 못했습니다."
                )
            )
        ),
        packs=criteria,
        missing_pack_ids=missing_pack_ids,
    )
    materials_gates = [
        _required_count(materials, "approved_non_drm_documents", 30, "approved_documents"),
        _required_count(materials, "evidence_bundles", 5, "evidence_bundles"),
        _required_true(materials, "rights_ledger_verified", "rights_ledger"),
        _required_true(materials, "manual_baseline_procedure_verified", "manual_baseline"),
    ]
    experts_gates = [
        _required_count(experts, "independent_experts", 2, "independent_experts"),
        _required_true(experts, "double_labeling_complete", "double_labeling"),
        _required_true(experts, "conflict_of_interest_checked", "conflict_of_interest"),
    ]
    parser_gates = [
        _required_true(parser, "fixture_parse_gate_passed", "parser_fixtures"),
        _required_true(parser, "critical_silent_omission_zero", "parser_silent_omission"),
        _required_true(parser, "locator_replay_100_percent", "parser_locator"),
        _required_true(parser, "resource_limits_verified", "parser_limits"),
    ]
    security_gates = [
        _required_true(security, "av_fail_closed_verified", "av_fail_closed"),
        _required_true(security, "parser_egress_blocked_verified", "parser_egress"),
        _required_true(security, "acl_security_suite_passed", "acl_security"),
        _required_true(security, "supply_chain_gate_passed", "supply_chain"),
    ]
    offline_gates = [
        _required_true(offline, "windows_x86_64_installer_smoke_passed", "windows_installer"),
        _required_true(offline, "air_gapped_install_update_rollback_passed", "offline_lifecycle"),
        _required_true(offline, "linux_bundle_gate_passed", "linux_bundle"),
    ]
    recovery_gates = [
        _required_true(recovery, "restore_verified", "restore"),
        _required_true(recovery, "audit_chain_verified", "audit_chain"),
        _numeric(recovery, "rpo_hours", "RPO", maximum=24),
        _numeric(recovery, "rto_hours", "RTO", maximum=8),
    ]
    uat_gates = [
        _required_count(uat, "organizations", 3, "pilot_organizations"),
        _required_true(uat, "e2e_scenarios_passed", "uat_e2e"),
        _required_true(uat, "user_training_completed", "uat_training"),
    ]
    groups = {
        "criteria_packs": criteria_gate,
        "evidence_artifacts": {
            "gate": "evidence_artifacts",
            **evidence_artifacts,
        },
        "materials": {
            "gate": "materials",
            "status": _status([item["status"] for item in materials_gates]),
            "checks": materials_gates,
        },
        "experts": {
            "gate": "experts",
            "status": _status([item["status"] for item in experts_gates]),
            "checks": experts_gates,
        },
        "parser": {
            "gate": "parser",
            "status": _status([item["status"] for item in parser_gates]),
            "checks": parser_gates,
        },
        "metrics": _metrics_summary(metrics, pilot=stage == "pilot"),
        "security": {
            "gate": "security",
            "status": _status([item["status"] for item in security_gates]),
            "checks": security_gates,
        },
        "offline": {
            "gate": "offline",
            "status": _status([item["status"] for item in offline_gates]),
            "checks": offline_gates,
        },
        "recovery": {
            "gate": "recovery",
            "status": _status([item["status"] for item in recovery_gates]),
            "checks": recovery_gates,
        },
        "uat": {
            "gate": "uat",
            "status": _status([item["status"] for item in uat_gates]),
            "checks": uat_gates,
        },
    }
    rules_keys = ("criteria_packs", "materials", "experts", "parser", "metrics")
    if require_artifacts:
        rules_keys = ("criteria_packs", "evidence_artifacts", *rules_keys[1:])
    pilot_keys = rules_keys + ("security", "offline", "recovery", "uat")
    rules_status = _status([groups[key]["status"] for key in rules_keys])
    pilot_status = _status([groups[key]["status"] for key in pilot_keys])
    return {
        "schema": "ksecproof-readiness-v1",
        "stage_requested": stage,
        "rules_mvp": {"status": rules_status, "gates": {key: groups[key] for key in rules_keys}},
        "pilot": {"status": pilot_status, "gates": {key: groups[key] for key in pilot_keys}},
        "status": rules_status if stage == "rules-mvp" else pilot_status,
        "generated_at": datetime.now(UTC).isoformat(),
    }


def load_json(path: str | Path) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"JSON object required: {path}")
    return value
