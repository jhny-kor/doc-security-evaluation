"""Fail-closed governance for signed K-SecProof criteria packs."""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_bytes, canonical_hash
from .domain import CriteriaPack
from .schema_validation import schema_errors

SIGNATURE_ALGORITHM = "ed25519"
_VERSION = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_SPECIFIER = re.compile(r"(>=|<=|==|>|<)\s*(\d+(?:\.\d+){0,2})")
_OFFICIAL_MARKERS = ("kisa", "nis", "국정원", "국가정보원", "한국인터넷진흥원")
_SUPPORTED_OPERATORS = {
    "document_identity",
    "effective_date_period",
    "approval_state",
    "document_version",
    "cover_revision_version",
    "required_evidence_type",
    "execution_result",
    "evidence_period_overlap",
    "frequency_execution_interval",
    "quality_gate",
    "document_evidence",
}
_FIXTURE_KINDS = (
    "positive",
    "negative",
    "boundary",
    "ambiguous",
    "parser-warning",
    "regression",
)


class CriteriaRegistryError(ValueError):
    """Raised when a criteria pack cannot pass a governance gate."""


@dataclass(frozen=True)
class GovernanceStatus:
    pack_id: str
    version: str
    status: str
    signature_valid: bool
    rights_valid: bool
    approval_valid: bool
    compatibility_valid: bool
    activation_allowed: bool
    errors: tuple[str, ...] = ()

    @property
    def valid(self) -> bool:
        return not self.errors


def canonical_manifest(manifest: Mapping[str, Any]) -> bytes:
    """Return the exact bytes signed by this module."""
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return canonical_bytes(unsigned)


def manifest_hash(manifest: Mapping[str, Any]) -> str:
    return canonical_hash({key: value for key, value in manifest.items() if key != "signature"})


def sign_manifest(
    manifest: Mapping[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
) -> dict[str, Any]:
    """Return a signed copy; the caller must explicitly choose where to write it."""
    if not key_id.strip():
        raise CriteriaRegistryError("key_id is required")
    signed = copy.deepcopy(dict(manifest))
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signature = private_key.sign(canonical_manifest(signed))
    signed["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "public_key": base64.b64encode(public_key).decode("ascii"),
        "value": base64.b64encode(signature).decode("ascii"),
        "manifest_sha256": manifest_hash(signed),
    }
    return signed


def verify_manifest_signature(manifest: Mapping[str, Any], public_key: Ed25519PublicKey) -> bool:
    signature = manifest.get("signature")
    if not isinstance(signature, Mapping) or signature.get("algorithm") != SIGNATURE_ALGORITHM:
        return False
    try:
        value = base64.b64decode(signature["value"], validate=True)
        expected_hash = signature["manifest_sha256"]
        public_key.verify(value, canonical_manifest(manifest))
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False
    return expected_hash == manifest_hash(manifest)


def load_trusted_public_keys(raw: str | None) -> dict[str, Ed25519PublicKey]:
    """Decode an administrator-supplied key map; embedded keys are not trust roots."""
    if not raw:
        return {}
    payload = json.loads(raw)
    if isinstance(payload, Mapping):
        entries = [{"key_id": key_id, "public_key": value} for key_id, value in payload.items()]
    elif isinstance(payload, list):
        entries = payload
    else:
        raise ValueError("trusted key configuration must be an object or list")
    trusted: dict[str, Ed25519PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("trusted key entry must be an object")
        key_id = str(entry.get("key_id", "")).strip()
        encoded = str(entry.get("public_key", ""))
        if not key_id or not encoded:
            raise ValueError("trusted key entries require key_id and public_key")
        if key_id in trusted:
            raise ValueError(f"duplicate trusted key_id: {key_id}")
        raw_key = base64.b64decode(encoded, validate=True)
        trusted[key_id] = Ed25519PublicKey.from_public_bytes(raw_key)
    return trusted


def trusted_public_keys_from_env(name: str) -> dict[str, Ed25519PublicKey]:
    return load_trusted_public_keys(os.getenv(name))


def _version(value: str) -> tuple[int, int, int]:
    match = _VERSION.match(value.strip())
    if not match:
        raise ValueError(value)
    return tuple(int(part or 0) for part in match.groups())


def _compatible(value: Any, current: str) -> bool:
    if not value:
        return False
    if isinstance(value, (list, tuple)):
        return all(_compatible(item, current) for item in value)
    if not isinstance(value, str):
        return False
    try:
        actual = _version(current)
    except ValueError:
        return False
    for operator, expected_text in _SPECIFIER.findall(value):
        expected = _version(expected_text)
        if not {
            ">=": actual >= expected,
            "<=": actual <= expected,
            "==": actual == expected,
            ">": actual > expected,
            "<": actual < expected,
        }[operator]:
            return False
    return bool(_SPECIFIER.search(value)) or value.strip() == current


def _contains_official_content(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(_contains_official_content(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_official_content(item) for item in value)
    if isinstance(value, str):
        lowered = value.casefold()
        korean_markers = _OFFICIAL_MARKERS[2:]
        return any(marker in lowered for marker in korean_markers) or bool(
            re.search(r"\b(?:kisa|nis)\b", lowered)
        )
    return False


def _approval_errors(pack: Mapping[str, Any], rights: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if not rights.get("approved_for_execution", False):
        errors.append("approval: approved_for_execution is false")
    approval = rights.get("approval", pack.get("approval"))
    if isinstance(approval, Mapping):
        if approval.get("status") not in {"APPROVED", "approved"}:
            errors.append("approval: approval status is not APPROVED")
        approver = str(approval.get("approver") or approval.get("approved_by") or "").strip()
        if not approver:
            errors.append("approval: approver is required")
        if not (approval.get("approved_at") or approval.get("approval_date")):
            errors.append("approval: approved_at is required")
        owner = str(rights.get("owner", "")).strip()
        if approver and owner and approver.casefold() == owner.casefold():
            errors.append("approval: maker-checker self-approval is forbidden")
        if approval.get("revoked_at"):
            errors.append("approval: approval is revoked")
        expires_at = approval.get("expires_at")
        if expires_at:
            try:
                expiry = date.fromisoformat(str(expires_at)[:10])
            except ValueError:
                errors.append("approval: expires_at must be an ISO date")
            else:
                if expiry < datetime.now(UTC).date():
                    errors.append("approval: approval has expired")
    elif rights.get("approved_by") and rights.get("approval_date"):
        if str(rights.get("approved_by")).casefold() == str(rights.get("owner", "")).casefold():
            errors.append("approval: maker-checker self-approval is forbidden")
    else:
        errors.append("approval: approval record is required")
    return errors


def _approval_valid(pack: Mapping[str, Any], rights: Mapping[str, Any]) -> bool:
    return not _approval_errors(pack, rights)


def _schema_errors(manifest: Mapping[str, Any]) -> list[str]:
    """Validate the JSON contract plus cross-reference constraints."""
    errors = [
        f"json-schema: {error}"
        for error in schema_errors("criteria-pack-v1.schema.json", manifest)
    ]
    required = {
        "pack_id",
        "version",
        "status",
        "rights",
        "controls",
        "rules",
        "aggregation",
        "fixtures",
        "compatibility",
    }
    missing = sorted(required - set(manifest))
    if missing:
        errors.append("schema: missing required fields: " + ", ".join(missing))
    if not isinstance(manifest.get("pack_id"), str) or not manifest.get("pack_id", "").strip():
        errors.append("schema: pack_id must be a non-empty string")
    if not isinstance(manifest.get("version"), str) or not manifest.get("version", "").strip():
        errors.append("schema: version must be a non-empty string")
    if manifest.get("status") not in {"DEVELOPMENT_ONLY", "DRAFT", "APPROVED", "RETIRED"}:
        errors.append("schema: unsupported status")
    rights = manifest.get("rights")
    if not isinstance(rights, Mapping):
        errors.append("schema: rights must be an object")
    else:
        for field_name in ("basis", "owner", "approved_for_execution"):
            if field_name not in rights:
                errors.append(f"schema: rights.{field_name} is required")
        if not isinstance(rights.get("approved_for_execution"), bool):
            errors.append("schema: rights.approved_for_execution must be boolean")
    rules = manifest.get("rules")
    rule_ids: set[str] = set()
    if not isinstance(rules, list) or not rules:
        errors.append("schema: rules must be a non-empty array")
    else:
        for index, rule in enumerate(rules):
            if not isinstance(rule, Mapping):
                errors.append(f"schema: rules[{index}] must be an object")
                continue
            rule_id = rule.get("rule_id")
            if not isinstance(rule_id, str) or not rule_id.strip() or rule_id in rule_ids:
                errors.append(f"schema: rules[{index}].rule_id must be unique and non-empty")
            rule_ids.add(str(rule_id))
            for field_name in ("version", "category", "operator", "provenance", "tests"):
                if field_name not in rule:
                    errors.append(f"schema: rules[{index}].{field_name} is required")
            if not isinstance(rule.get("provenance"), Mapping):
                errors.append(f"schema: rules[{index}].provenance must be an object")
            tests = rule.get("tests")
            if not isinstance(tests, Mapping):
                errors.append(f"schema: rules[{index}].tests must be an object")
            else:
                for fixture_kind in _FIXTURE_KINDS:
                    if not isinstance(tests.get(fixture_kind), list):
                        errors.append(
                            f"schema: rules[{index}].tests.{fixture_kind} must be an array"
                        )
                    elif not tests[fixture_kind]:
                        errors.append(
                            f"schema: rules[{index}].tests.{fixture_kind} must not be empty"
                        )
    controls = manifest.get("controls")
    if not isinstance(controls, list) or not controls:
        errors.append("schema: controls must be a non-empty array")
    else:
        control_ids: set[str] = set()
        for index, control in enumerate(controls):
            if not isinstance(control, Mapping):
                errors.append(f"schema: controls[{index}] must be an object")
                continue
            control_id = control.get("control_id")
            if (
                not isinstance(control_id, str)
                or not control_id.strip()
                or control_id in control_ids
            ):
                errors.append(f"schema: controls[{index}].control_id must be unique and non-empty")
            control_ids.add(str(control_id))
            if not isinstance(control.get("name"), str) or not control.get("name", "").strip():
                errors.append(f"schema: controls[{index}].name must be a non-empty string")
            referenced = control.get("rule_ids")
            if not isinstance(referenced, list) or not referenced or any(
                not isinstance(item, str) or item not in rule_ids for item in referenced
            ):
                errors.append(f"schema: controls[{index}].rule_ids has an invalid reference")
    aggregation = manifest.get("aggregation")
    if not isinstance(aggregation, Mapping) or set(aggregation) != {
        "all_required_pass",
        "evidence_missing",
        "partial",
        "quality_error",
    }:
        errors.append("schema: aggregation must define all four verdict policies")
    elif dict(aggregation) != {
        "all_required_pass": "COMPLIANT",
        "evidence_missing": "NON_COMPLIANT",
        "partial": "PARTIAL",
        "quality_error": "UNDETERMINED",
    }:
        errors.append("schema: aggregation policy is not fail-closed")
    fixtures = manifest.get("fixtures")
    if not isinstance(fixtures, Mapping):
        errors.append("schema: fixtures must be an object")
    else:
        fixture_ids: dict[str, set[str]] = {}
        for fixture_kind in _FIXTURE_KINDS:
            if not isinstance(fixtures.get(fixture_kind), list) or not fixtures[fixture_kind]:
                errors.append(f"schema: fixtures.{fixture_kind} must be a non-empty array")
                fixture_ids[fixture_kind] = set()
                continue
            values = fixtures[fixture_kind]
            if any(not isinstance(item, str) or not item.strip() for item in values):
                errors.append(f"schema: fixtures.{fixture_kind} must contain non-empty strings")
            string_values = [item for item in values if isinstance(item, str)]
            if len(set(string_values)) != len(string_values):
                errors.append(f"schema: fixtures.{fixture_kind} must not contain duplicates")
            fixture_ids[fixture_kind] = set(string_values)
        if isinstance(rules, list):
            for index, rule in enumerate(rules):
                if not isinstance(rule, Mapping) or not isinstance(rule.get("tests"), Mapping):
                    continue
                for fixture_kind in _FIXTURE_KINDS:
                    references = rule["tests"].get(fixture_kind, [])
                    if not isinstance(references, list):
                        continue
                    for fixture_id in references:
                        if (
                            not isinstance(fixture_id, str)
                            or fixture_id not in fixture_ids.get(fixture_kind, set())
                        ):
                            errors.append(
                                f"schema: rules[{index}].tests.{fixture_kind} references "
                                f"unknown fixture {fixture_id!r}"
                            )
    compatibility = manifest.get("compatibility")
    if not isinstance(compatibility, Mapping):
        errors.append("schema: compatibility must be an object")
    return errors


def assess_pack(
    manifest: Mapping[str, Any],
    *,
    application_version: str = "0.1.0",
    document_ir_version: str = "1.1.0",
    python_version: str | None = None,
    development: bool = False,
    trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
    require_trusted_signature: bool = False,
) -> GovernanceStatus:
    """Assess all admission gates without mutating or activating the pack."""
    errors: list[str] = []
    pack_id = str(manifest.get("pack_id", ""))
    version = str(manifest.get("version", ""))
    status = str(manifest.get("status", ""))
    errors.extend(_schema_errors(manifest))
    try:
        candidate = dict(manifest)
        signature = candidate.get("signature")
        if isinstance(signature, Mapping):
            candidate["signature"] = signature.get("value")
        CriteriaPack.model_validate(candidate)
    except ValueError as exc:
        errors.append(f"schema: {exc}")

    rules = manifest.get("rules")
    rule_ids: set[str] = set()
    if not isinstance(rules, list) or not rules:
        errors.append("rules: at least one rule is required")
    else:
        for rule in rules:
            if not isinstance(rule, Mapping):
                errors.append("rules: each rule must be an object")
                continue
            rule_id = str(rule.get("rule_id", ""))
            if not rule_id or rule_id in rule_ids:
                errors.append("rules: rule_id values must be unique and non-empty")
            rule_ids.add(rule_id)
            if rule.get("operator") not in _SUPPORTED_OPERATORS:
                errors.append(f"rules: unsupported operator for {rule_id}")
    controls = manifest.get("controls")
    if not isinstance(controls, list) or not controls:
        errors.append("controls: at least one control is required")
    else:
        for control in controls:
            if not isinstance(control, Mapping):
                errors.append("controls: each control must be an object")
                continue
            referenced = control.get("rule_ids", [])
            if not isinstance(referenced, list) or not referenced:
                errors.append(
                    f"controls: rule_ids are required for {control.get('control_id', '')}"
                )
            elif any(item not in rule_ids for item in referenced):
                errors.append(
                    f"controls: unknown rule reference in {control.get('control_id', '')}"
                )
    aggregation = manifest.get("aggregation", {})
    allowed_verdicts = {"COMPLIANT", "PARTIAL", "NON_COMPLIANT", "UNDETERMINED"}
    required_aggregation = {"all_required_pass", "evidence_missing", "partial", "quality_error"}
    if (
        not isinstance(aggregation, Mapping)
        or set(aggregation) != required_aggregation
        or any(
        key not in {"all_required_pass", "evidence_missing", "partial", "quality_error"}
        or value not in allowed_verdicts
        for key, value in aggregation.items()
        )
    ):
        errors.append("aggregation: unsupported aggregation policy")

    rights = manifest.get("rights")
    rights_valid = isinstance(rights, Mapping)
    if not rights_valid:
        errors.append("rights: rights manifest is required")
        rights = {}
    elif not rights.get("basis") or not rights.get("owner"):
        errors.append("rights: basis and owner are required")
    source_register = rights.get("source_register")
    if status != "DEVELOPMENT_ONLY" and (
        not isinstance(source_register, list) or not source_register
    ):
        errors.append("rights: non-development packs require a source register")
    official_content = bool(rights.get("official_criteria_content", False))
    if status == "DEVELOPMENT_ONLY" and official_content:
        errors.append("rights: development-only packs cannot contain official criteria content")
    if not official_content and (
        _contains_official_content(manifest.get("controls", []))
        or _contains_official_content(manifest.get("rules", []))
    ):
        errors.append("rights: official NIS/KISA content is forbidden")
    if official_content and (
        not isinstance(source_register, list)
        or not source_register
        or not all(isinstance(item, Mapping) and item.get("sha256") for item in source_register)
    ):
        errors.append("rights: official-content packs require hashed source register entries")

    rule_quality = manifest.get("rule_quality")
    if official_content and status == "APPROVED":
        if not isinstance(rule_quality, Mapping):
            errors.append("rule_quality: expert approval profile is required")
        else:
            if rule_quality.get("status") != "EXPERT_APPROVED":
                errors.append("rule_quality: expert-approved status is required")
            if rule_quality.get("semantic_coverage") != "FULL_REQUIREMENTS":
                errors.append("rule_quality: full semantic coverage is required")
            if rule_quality.get("reviewed_rule_count") != len(rules):
                errors.append("rule_quality: every rule must have an expert review")
            if rule_quality.get("total_rule_count") != len(rules):
                errors.append("rule_quality: total_rule_count does not match rules")
            if not str(rule_quality.get("review_id", "")).strip():
                errors.append("rule_quality: review_id is required")

    approval_valid = _approval_valid(manifest, rights)
    if status in {"APPROVED", "DRAFT"} and not approval_valid:
        errors.extend(_approval_errors(manifest, rights))
    if status not in {"DEVELOPMENT_ONLY", "DRAFT", "APPROVED", "RETIRED"}:
        errors.append("status: unknown pack status")

    signature_valid = status == "DEVELOPMENT_ONLY" and not manifest.get("signature")
    signature = manifest.get("signature")
    if signature:
        try:
            key_id = str(signature["key_id"])
            embedded = base64.b64decode(signature["public_key"], validate=True)
            embedded_key = Ed25519PublicKey.from_public_bytes(embedded)
            trusted = trusted_public_keys.get(key_id) if trusted_public_keys is not None else None
            if trusted_public_keys is not None:
                trusted_bytes = trusted.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                ) if trusted else None
                signature_valid = bool(
                    trusted
                    and trusted_bytes == embedded
                    and verify_manifest_signature(manifest, trusted)
                )
            elif require_trusted_signature:
                signature_valid = False
            else:
                signature_valid = verify_manifest_signature(manifest, embedded_key)
        except (KeyError, TypeError, ValueError):
            signature_valid = False
    if signature and not signature_valid:
        errors.append(
            "signature: trusted Ed25519 root verification failed"
            if require_trusted_signature or trusted_public_keys is not None
            else "signature: supplied Ed25519 signature is invalid"
        )
    elif status != "DEVELOPMENT_ONLY" and not signature_valid:
        errors.append("signature: valid Ed25519 signature is required")

    compatibility = manifest.get("compatibility") or manifest.get("engine_compatibility")
    compatibility_valid = isinstance(compatibility, Mapping)
    if not compatibility_valid:
        errors.append("compatibility: compatibility manifest is required")
    else:
        app = compatibility.get("application") or compatibility.get("app")
        ir = compatibility.get("document_ir") or compatibility.get("ir")
        py = compatibility.get("python")
        current_python = python_version or ".".join(map(str, sys.version_info[:3]))
        compatibility_valid = (
            _compatible(app, application_version)
            and _compatible(ir, document_ir_version)
            and _compatible(py, current_python)
        )
        if not compatibility_valid:
            errors.append("compatibility: runtime versions are outside the pack range")

    activation_allowed = not errors and (
        status == "APPROVED"
        or (development and status in {"DRAFT", "DEVELOPMENT_ONLY"})
    )
    return GovernanceStatus(
        pack_id=pack_id,
        version=version,
        status=status,
        signature_valid=signature_valid,
        rights_valid=rights_valid and not any(error.startswith("rights:") for error in errors),
        approval_valid=approval_valid,
        compatibility_valid=compatibility_valid,
        activation_allowed=activation_allowed,
        errors=tuple(errors),
    )


@dataclass
class CriteriaPackRegistry:
    """In-memory registry with explicit status and activation transitions."""

    packs: dict[str, dict[str, Any]] = field(default_factory=dict)
    active: str | None = None
    active_keys: set[str] = field(default_factory=set)
    retired: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        # ``active`` is retained as a compatibility pointer for old snapshots;
        # execution tracks need an independent active version per pack.
        if self.active:
            self.active_keys.add(self.active)

    def register(
        self,
        manifest: Mapping[str, Any],
        *,
        development: bool | None = None,
        trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_trusted_signature: bool = False,
    ) -> GovernanceStatus:
        if development is None:
            development = os.getenv("KSECPROOF_ENV", "development") != "production"
        result = assess_pack(
            manifest,
            development=development,
            trusted_public_keys=trusted_public_keys,
            require_trusted_signature=require_trusted_signature,
        )
        if not result.valid:
            raise CriteriaRegistryError("; ".join(result.errors))
        key = f"{result.pack_id}@{result.version}"
        existing = self.packs.get(key)
        if existing is not None and canonical_bytes(existing) != canonical_bytes(manifest):
            raise CriteriaRegistryError(
                f"immutable criteria pack version already registered: {key}"
            )
        self.packs[key] = copy.deepcopy(dict(manifest))
        return result

    def get(self, pack_id: str, version: str) -> dict[str, Any]:
        key = f"{pack_id}@{version}"
        if key not in self.packs:
            raise CriteriaRegistryError(f"pack is not registered: {key}")
        return copy.deepcopy(self.packs[key])

    def list(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(self.packs[key]) for key in sorted(self.packs)]

    def status(
        self,
        pack_id: str,
        version: str,
        *,
        development: bool | None = None,
        trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_trusted_signature: bool = False,
    ) -> GovernanceStatus:
        key = f"{pack_id}@{version}"
        if key not in self.packs:
            raise CriteriaRegistryError(f"pack is not registered: {key}")
        if development is None:
            development = os.getenv("KSECPROOF_ENV", "development") != "production"
        return assess_pack(
            self.packs[key],
            development=development,
            trusted_public_keys=trusted_public_keys,
            require_trusted_signature=require_trusted_signature,
        )

    def activate(
        self,
        pack_id: str,
        version: str,
        *,
        development: bool = False,
        trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_trusted_signature: bool = False,
    ) -> GovernanceStatus:
        key = f"{pack_id}@{version}"
        if key not in self.packs:
            raise CriteriaRegistryError(f"pack is not registered: {key}")
        if key in self.retired:
            raise CriteriaRegistryError(f"retired criteria pack cannot be activated: {key}")
        result = assess_pack(
            self.packs[key],
            development=development,
            trusted_public_keys=trusted_public_keys,
            require_trusted_signature=require_trusted_signature,
        )
        if not result.activation_allowed:
            raise CriteriaRegistryError("pack cannot be activated: " + "; ".join(result.errors))
        self.active_keys.add(key)
        self.active = key
        return result

    def retire(self, pack_id: str, version: str) -> None:
        key = f"{pack_id}@{version}"
        if key not in self.packs:
            raise CriteriaRegistryError(f"pack is not registered: {key}")
        self.active_keys.discard(key)
        if self.active == key:
            self.active = sorted(self.active_keys)[-1] if self.active_keys else None
        self.retired.add(key)

    def is_retired(self, pack_id: str, version: str) -> bool:
        return f"{pack_id}@{version}" in self.retired

    def is_active(self, pack_id: str, version: str) -> bool:
        return f"{pack_id}@{version}" in self.active_keys
