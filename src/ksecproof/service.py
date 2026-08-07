"""Application service for the first end-to-end vertical slice."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from .auth import needs_rehash, password_hash, verify_password
from .canonical import canonical_bytes, canonical_hash, sha256_bytes
from .criteria import (
    bundled_framework_pack_path,
    criteria_pack_hash,
    default_pack_path,
    load_criteria_pack,
)
from .criteria_registry import (
    CriteriaPackRegistry,
    CriteriaRegistryError,
    manifest_hash,
    trusted_public_keys_from_env,
)
from .domain import (
    AssessmentPeriod,
    AssessmentRun,
    ControlAssessment,
    DestructionRequest,
    EvidenceLink,
    EvidenceVersion,
    ExecutionManifest,
    IRWarning,
    ParseArtifact,
    ParseState,
    Project,
    RemediationRequest,
    RetentionPolicy,
    ReviewDecision,
    ReviewState,
    UploadSession,
    UserAccount,
    Verdict,
    WarningSeverity,
    utcnow,
)
from .facts import extract_facts
from .frameworks import (
    COMMON_QUALITY_FRAMEWORK_ID,
    DEFAULT_FRAMEWORK_IDS,
    framework_catalog,
    framework_definition,
)
from .parser_ipc import ParserIPCError, submit_parse
from .parsers import ParserRegistry, canonical_ir_hash
from .readiness import PASS, check_readiness, load_json
from .reporting import Signer, build_report
from .rules import RuleContext, assess_rules
from .safety import MAX_FILE_BYTES, detect_bytes
from .schema_validation import SchemaValidationError, validate_schema
from .storage import MemoryStore


class ServiceError(ValueError):
    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
        *,
        retryable: bool | None = None,
        details: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.retryable = status_code >= 500 if retryable is None else retryable
        self.details = details or {}
        self.correlation_id = correlation_id


def _file_set_hash(root: Path, suffixes: tuple[str, ...]) -> str:
    entries = []
    if root.is_dir():
        for path in sorted(
            item for item in root.rglob("*") if item.is_file() and item.suffix in suffixes
        ):
            entries.append(
                {"path": str(path.relative_to(root)), "sha256": sha256_bytes(path.read_bytes())}
            )
    return canonical_hash(entries)


class KSecProofService:
    def __init__(self, store: MemoryStore | None = None) -> None:
        self.store = store or MemoryStore()
        self.criteria_registry = CriteriaPackRegistry(
            self.store.criteria_packs,
            active_keys=set(getattr(self.store, "criteria_pack_active_keys", set())),
            retired={
                key
                for key, state in self.store.criteria_pack_lifecycle.items()
                if state == "RETIRED"
            },
        )
        if self.store.criteria_pack_active:
            self.criteria_registry.active_keys.add(self.store.criteria_pack_active)
        self.criteria_registry.active = self.store.criteria_pack_active or (
            sorted(self.criteria_registry.active_keys)[-1]
            if self.criteria_registry.active_keys
            else None
        )
        self.parsers = ParserRegistry()
        production_store = os.getenv("KSECPROOF_ENV", "development") == "production" and getattr(
            self.store, "queue_runs", False
        )
        production_environment = os.getenv("KSECPROOF_ENV", "development") == "production"
        if production_store and os.getenv("KSECPROOF_PARSER_MODE", "isolated") != "isolated":
            raise ServiceError(
                "PARSER_ISOLATION_REQUIRED",
                "production에서는 격리 parser worker가 필요합니다.",
                503,
            )
        self.criteria_pack = None
        try:
            self.criteria_pack = load_criteria_pack(development=not production_environment)
        except Exception as exc:
            # A test/local in-memory service may still be inspected in a
            # production environment, but a durable production store must not
            # start without an approved, trusted common pack.
            if production_store:
                raise ServiceError(
                    "CRITERIA_PACK_INVALID",
                    "공통 기준팩 설정을 확인할 수 없습니다.",
                    503,
                ) from exc
        self.framework_packs = {}
        self.framework_pack_errors: dict[str, str] = {}
        for definition in framework_catalog():
            configured_path = os.getenv(definition["criteria_pack_env"])
            if not configured_path and not production_store and not production_environment:
                bundled = bundled_framework_pack_path(definition["criteria_pack_id"])
                configured_path = str(bundled) if bundled else None
            if not configured_path:
                continue
            try:
                pack = load_criteria_pack(configured_path, development=not production_environment)
                if pack.pack_id != definition["criteria_pack_id"]:
                    raise ValueError("criteria pack id does not match its evaluation track")
                self.framework_packs[definition["framework_id"]] = pack
            except Exception as exc:
                self.framework_pack_errors[definition["framework_id"]] = "CONFIGURATION_ERROR"
                if production_store:
                    raise ServiceError(
                        "CRITERIA_PACK_INVALID",
                        "평가 기준팩 설정을 확인할 수 없습니다.",
                        503,
                    ) from exc
        self._seed_criteria_registry(production_environment)
        self.signer = Signer(required=production_store)
        self.metrics: dict[str, int] = {
            "runs_total": 0,
            "evidence_uploads_total": 0,
            "evidence_upload_rejections_total": 0,
            "reports_total": 0,
            "parser_documents_total": 0,
            "parser_warnings_total": 0,
            "parser_divergence_total": 0,
            "manual_review_total": 0,
            "external_egress_attempts_total": 0,
            "audit_integrity_failures_total": 0,
        }

    def _seed_criteria_registry(self, production_environment: bool) -> None:
        paths: list[Path] = [default_pack_path()]
        for definition in framework_catalog():
            configured = os.getenv(definition["criteria_pack_env"])
            candidate = (
                Path(configured)
                if configured
                else bundled_framework_pack_path(definition["criteria_pack_id"])
            )
            if candidate:
                paths.append(candidate)
        for path in paths:
            try:
                manifest = json.loads(path.read_text(encoding="utf-8"))
                key = f"{manifest.get('pack_id', '')}@{manifest.get('version', '')}"
                if key not in self.store.criteria_packs:
                    self.criteria_registry.register(
                        manifest,
                        development=not production_environment,
                        trusted_public_keys=(
                            trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
                            if production_environment
                            else None
                        ),
                        require_trusted_signature=production_environment,
                    )
                if key in self.store.criteria_packs:
                    self.store.criteria_pack_lifecycle.setdefault(key, "REGISTERED")
            except (OSError, json.JSONDecodeError, ValueError, CriteriaRegistryError):
                # Bundled draft packs are intentionally absent from the
                # production registry until an institution supplies a signed
                # approved replacement.
                continue

    @staticmethod
    def _criteria_error(exc: CriteriaRegistryError) -> ServiceError:
        message = str(exc)
        if "signature" in message or "trusted" in message:
            code = "CRITERIA_SIGNATURE_INVALID"
        elif "rights" in message or "approval" in message:
            code = "CRITERIA_RIGHTS_INCOMPLETE"
        elif "compatibility" in message:
            code = "CRITERIA_INCOMPATIBLE_ENGINE"
        elif "immutable" in message:
            code = "CRITERIA_VERSION_IMMUTABLE"
        elif "retired" in message:
            code = "CRITERIA_RETIRED"
        else:
            code = "CRITERIA_SCHEMA_INVALID"
        return ServiceError(
            code,
            "기준팩 거버넌스 검증에 실패했습니다.",
            400,
            details={"reason": message},
        )

    def criteria_pack_catalog(self) -> list[dict[str, Any]]:
        production = os.getenv("KSECPROOF_ENV", "development") == "production"
        trusted = (
            trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
            if production
            else None
        )
        items = []
        for manifest in self.criteria_registry.list():
            status = self.criteria_registry.status(
                str(manifest["pack_id"]),
                str(manifest["version"]),
                development=not production,
                trusted_public_keys=trusted,
                require_trusted_signature=production,
            )
            lifecycle_state = self.store.criteria_pack_lifecycle.get(
                f"{status.pack_id}@{status.version}",
                "ACTIVE"
                if self.criteria_registry.is_active(status.pack_id, status.version)
                else status.status,
            )
            governance = {
                "valid": status.valid,
                "signature_valid": status.signature_valid,
                "rights_valid": status.rights_valid,
                "approval_valid": status.approval_valid,
                "compatibility_valid": status.compatibility_valid,
                "activation_allowed": status.activation_allowed
                and lifecycle_state not in {"REVOKED", "ARCHIVED"},
                "errors": list(status.errors),
            }
            if lifecycle_state in {"REVOKED", "ARCHIVED"}:
                governance["valid"] = False
                governance["errors"].append(f"lifecycle: pack is {lifecycle_state.lower()}")
            items.append(
                {
                    "pack_id": status.pack_id,
                    "version": status.version,
                    "status": status.status,
                    "active": self.criteria_registry.is_active(status.pack_id, status.version),
                    "lifecycle_state": lifecycle_state,
                    "manifest_sha256": manifest_hash(manifest),
                    "governance": governance,
                    "control_count": len(manifest.get("controls", [])),
                    "rule_count": len(manifest.get("rules", [])),
                }
            )
        return items

    def criteria_pack_manifest(self, pack_id: str, version: str) -> dict[str, Any]:
        try:
            return self.criteria_registry.get(pack_id, version)
        except CriteriaRegistryError as exc:
            raise ServiceError("OBJECT_NOT_FOUND", "기준팩을 찾을 수 없습니다.", 404) from exc

    def import_criteria_pack(
        self, manifest: dict[str, Any], actor_id: str, *, role: str
    ) -> dict[str, Any]:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "기준팩 등록은 관리자만 수행할 수 있습니다.", 403)
        if len(json.dumps(manifest, ensure_ascii=False).encode("utf-8")) > 5 * 1024 * 1024:
            raise ServiceError("CRITERIA_SIZE_EXCEEDED", "기준팩 크기 한도를 초과했습니다.", 413)
        production = os.getenv("KSECPROOF_ENV", "development") == "production"
        try:
            status = self.criteria_registry.register(
                manifest,
                development=not production,
                trusted_public_keys=(
                    trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
                    if production
                    else None
                ),
                require_trusted_signature=production,
            )
        except (CriteriaRegistryError, ValueError) as exc:
            raise self._criteria_error(exc) from exc
        self.store.audit.append(
            "CRITERIA_PACK_IMPORTED",
            actor_id,
            {
                "pack_id": status.pack_id,
                "version": status.version,
                "manifest_sha256": manifest_hash(manifest),
            },
            None,
        )
        self.store.criteria_pack_lifecycle.setdefault(
            f"{status.pack_id}@{status.version}", "REGISTERED"
        )
        self._flush()
        return next(
            item
            for item in self.criteria_pack_catalog()
            if item["pack_id"] == status.pack_id and item["version"] == status.version
        )

    def validate_criteria_pack(self, pack_id: str, version: str) -> dict[str, Any]:
        self.criteria_pack_manifest(pack_id, version)
        return next(
            item
            for item in self.criteria_pack_catalog()
            if item["pack_id"] == pack_id and item["version"] == version
        )

    def activate_criteria_pack(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "기준팩 활성화는 관리자만 수행할 수 있습니다.", 403)
        production = os.getenv("KSECPROOF_ENV", "development") == "production"
        try:
            key = f"{pack_id}@{version}"
            lifecycle_state = self.store.criteria_pack_lifecycle.get(key, "REGISTERED")
            if lifecycle_state in {"RETIRED", "REVOKED", "ARCHIVED"}:
                raise CriteriaRegistryError("retired criteria pack cannot be activated")
            if production and lifecycle_state != "APPROVED":
                raise ServiceError(
                    "CRITERIA_APPROVAL_REQUIRED",
                    "production 기준팩은 승인 상태에서만 활성화할 수 있습니다.",
                    409,
                    details={"lifecycle_state": lifecycle_state},
                )
            result = self.criteria_registry.activate(
                pack_id,
                version,
                development=not production,
                trusted_public_keys=(
                    trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
                    if production
                    else None
                ),
                require_trusted_signature=production,
            )
        except (CriteriaRegistryError, ValueError) as exc:
            raise self._criteria_error(exc) from exc
        self.store.criteria_pack_active_keys = set(self.criteria_registry.active_keys)
        self.store.criteria_pack_active = self.criteria_registry.active
        self.store.criteria_pack_lifecycle[f"{result.pack_id}@{result.version}"] = "ACTIVE"
        self.store.audit.append(
            "CRITERIA_PACK_ACTIVATED",
            actor_id,
            {"pack_id": result.pack_id, "version": result.version},
            None,
        )
        self._flush()
        return self.validate_criteria_pack(pack_id, version)

    def retire_criteria_pack(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "기준팩 폐기는 관리자만 수행할 수 있습니다.", 403)
        lifecycle_state = self.store.criteria_pack_lifecycle.get(f"{pack_id}@{version}")
        if lifecycle_state in {"REVOKED", "ARCHIVED"}:
            raise ServiceError(
                "CRITERIA_LIFECYCLE_LOCKED",
                "철회·보관된 기준팩은 폐기 상태로 바꿀 수 없습니다.",
                409,
            )
        try:
            self.criteria_registry.retire(pack_id, version)
        except CriteriaRegistryError as exc:
            raise ServiceError("OBJECT_NOT_FOUND", "기준팩을 찾을 수 없습니다.", 404) from exc
        self.store.criteria_pack_active_keys = set(self.criteria_registry.active_keys)
        self.store.criteria_pack_active = self.criteria_registry.active
        self.store.criteria_pack_lifecycle[f"{pack_id}@{version}"] = "RETIRED"
        self.store.audit.append(
            "CRITERIA_PACK_RETIRED",
            actor_id,
            {"pack_id": pack_id, "version": version},
            None,
        )
        self._flush()
        return self.validate_criteria_pack(pack_id, version)

    def _set_criteria_lifecycle(
        self,
        pack_id: str,
        version: str,
        actor_id: str,
        *,
        role: str,
        state: str,
        event_type: str,
    ) -> dict[str, Any]:
        if role != "admin":
            raise ServiceError(
                "FORBIDDEN", "기준팩 생명주기 변경은 관리자만 수행할 수 있습니다.", 403
            )
        key = f"{pack_id}@{version}"
        if key not in self.store.criteria_packs:
            raise ServiceError("OBJECT_NOT_FOUND", "기준팩을 찾을 수 없습니다.", 404)
        current = self.store.criteria_pack_lifecycle.get(key, "REGISTERED")
        if current == "ARCHIVED" and state != "ARCHIVED":
            raise ServiceError(
                "CRITERIA_ARCHIVED", "보관된 기준팩은 다시 활성화할 수 없습니다.", 409
            )
        if state == "REVOKED" and current == "ACTIVE":
            self.criteria_registry.active_keys.discard(key)
            if self.criteria_registry.active == key:
                self.criteria_registry.active = (
                    sorted(self.criteria_registry.active_keys)[-1]
                    if self.criteria_registry.active_keys
                    else None
                )
        if state == "ARCHIVED" and current == "ACTIVE":
            self.criteria_registry.active_keys.discard(key)
            if self.criteria_registry.active == key:
                self.criteria_registry.active = (
                    sorted(self.criteria_registry.active_keys)[-1]
                    if self.criteria_registry.active_keys
                    else None
                )
        self.store.criteria_pack_lifecycle[key] = state
        self.store.criteria_pack_active_keys = set(self.criteria_registry.active_keys)
        self.store.criteria_pack_active = self.criteria_registry.active
        if state in {"REVOKED", "ARCHIVED"}:
            self.criteria_registry.retired.add(key)
        self.store.audit.append(
            event_type,
            actor_id,
            {"pack_id": pack_id, "version": version, "from": current, "to": state},
            None,
        )
        self._flush()
        return next(
            item
            for item in self.criteria_pack_catalog()
            if item["pack_id"] == pack_id and item["version"] == version
        )

    def revoke_criteria_pack(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        return self._set_criteria_lifecycle(
            pack_id,
            version,
            actor_id,
            role=role,
            state="REVOKED",
            event_type="CRITERIA_PACK_REVOKED",
        )

    def archive_criteria_pack(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        return self._set_criteria_lifecycle(
            pack_id,
            version,
            actor_id,
            role=role,
            state="ARCHIVED",
            event_type="CRITERIA_PACK_ARCHIVED",
        )

    def submit_criteria_pack_review(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        if role not in {"admin", "reviewer"}:
            raise ServiceError("FORBIDDEN", "기준팩 검토 제출은 검토자만 수행할 수 있습니다.", 403)
        key = f"{pack_id}@{version}"
        lifecycle_state = self.store.criteria_pack_lifecycle.get(key, "REGISTERED")
        if lifecycle_state in {
            "RETIRED",
            "REVOKED",
            "ARCHIVED",
        }:
            raise ServiceError("CRITERIA_RETIRED", "폐기된 기준팩은 다시 검토할 수 없습니다.", 409)
        if lifecycle_state != "REGISTERED":
            raise ServiceError(
                "CRITERIA_REVIEW_STATE_INVALID",
                (
                    "이미 검토 중이거나 승인·활성화된 버전은 다시 검토할 수 없습니다. "
                    "새 버전을 등록하세요."
                ),
                409,
                details={"lifecycle_state": lifecycle_state},
            )
        result = self.validate_criteria_pack(pack_id, version)
        self.store.criteria_pack_lifecycle[key] = "IN_REVIEW"
        self.store.audit.append(
            "CRITERIA_PACK_SUBMITTED_FOR_REVIEW",
            actor_id,
            {"pack_id": pack_id, "version": version},
            None,
        )
        self._flush()
        return {**result, "workflow_state": "IN_REVIEW"}

    def approve_criteria_pack(
        self, pack_id: str, version: str, actor_id: str, *, role: str
    ) -> dict[str, Any]:
        if role not in {"admin", "reviewer"}:
            raise ServiceError("FORBIDDEN", "기준팩 승인은 검토자만 수행할 수 있습니다.", 403)
        result = self.validate_criteria_pack(pack_id, version)
        key = f"{pack_id}@{version}"
        lifecycle_state = self.store.criteria_pack_lifecycle.get(key, "REGISTERED")
        if lifecycle_state in {"RETIRED", "REVOKED", "ARCHIVED"}:
            raise ServiceError("CRITERIA_RETIRED", "폐기된 기준팩은 승인할 수 없습니다.", 409)
        if lifecycle_state != "IN_REVIEW":
            raise ServiceError(
                "CRITERIA_REVIEW_REQUIRED",
                "기준팩 승인 전에 검토 제출이 필요합니다.",
                409,
                details={"lifecycle_state": lifecycle_state},
            )
        review_event = next(
            (
                event
                for event in reversed(self.store.audit.events)
                if event.event_type == "CRITERIA_PACK_SUBMITTED_FOR_REVIEW"
                and event.payload.get("pack_id") == pack_id
                and event.payload.get("version") == version
            ),
            None,
        )
        if review_event is None:
            raise ServiceError(
                "CRITERIA_REVIEW_REQUIRED",
                "기준팩 검토 제출 이력을 확인할 수 없습니다.",
                409,
            )
        if review_event.actor_id == actor_id:
            raise ServiceError(
                "CRITERIA_SELF_APPROVAL",
                "기준팩을 제출한 사용자는 같은 버전을 승인할 수 없습니다.",
                409,
            )
        if not result["governance"]["valid"]:
            raise ServiceError(
                "CRITERIA_APPROVAL_REQUIRED",
                "기준팩 승인 전에 권리·서명·호환성 검증을 통과해야 합니다.",
                409,
                details={"errors": result["governance"]["errors"]},
            )
        if result["status"] != "APPROVED":
            raise ServiceError(
                "CRITERIA_APPROVAL_REQUIRES_SIGNED_VERSION",
                "승인은 status=APPROVED와 승인된 서명이 포함된 새 불변 버전으로 등록해야 합니다.",
                409,
            )
        self.store.criteria_pack_lifecycle[f"{pack_id}@{version}"] = "APPROVED"
        self.store.audit.append(
            "CRITERIA_PACK_APPROVED",
            actor_id,
            {"pack_id": pack_id, "version": version},
            None,
        )
        self._flush()
        return {**result, "workflow_state": "APPROVED"}

    def criteria_pack_diff(
        self, pack_id: str, from_version: str, to_version: str
    ) -> dict[str, Any]:
        left = self.criteria_pack_manifest(pack_id, from_version)
        right = self.criteria_pack_manifest(pack_id, to_version)
        changed: dict[str, Any] = {}
        for field in ("rights", "controls", "rules", "aggregation", "compatibility", "fixtures"):
            if left.get(field) != right.get(field):
                changed[field] = {"from": left.get(field), "to": right.get(field)}
        return {
            "pack_id": pack_id,
            "from_version": from_version,
            "to_version": to_version,
            "from_manifest_sha256": manifest_hash(left),
            "to_manifest_sha256": manifest_hash(right),
            "changed": changed,
        }

    def framework_catalog(self) -> list[dict[str, Any]]:
        result = []
        for item in framework_catalog():
            framework_id = item["framework_id"]
            pack = self.framework_packs.get(framework_id)
            item.pop("criteria_pack_env", None)
            if pack:
                item["criteria"] = [
                    {
                        "control_id": str(control.get("control_id", "")),
                        "name": str(control.get("name", "")),
                        "required": bool(control.get("required", False)),
                    }
                    for control in pack.controls
                ]
                item.update(
                    execution_status="READY",
                    criteria_pack_status=pack.status,
                    criteria_pack_version=pack.version,
                    criteria_pack_hash=criteria_pack_hash(pack),
                    control_count=len(pack.controls),
                )
            elif framework_id in self.framework_pack_errors:
                item["criteria"] = []
                item.update(
                    execution_status="CONFIGURATION_ERROR",
                    criteria_pack_status="INVALID",
                    criteria_pack_version=None,
                    control_count=0,
                )
            else:
                item["criteria"] = []
                item.update(
                    execution_status="UNMEASURED",
                    criteria_pack_status="NOT_CONFIGURED",
                    criteria_pack_version=None,
                    control_count=0,
                )
            result.append(item)
        return result

    def parser_catalog(self) -> dict[str, Any]:
        lock_path = Path(
            os.getenv(
                "KSECPROOF_PARSER_LOCK_PATH",
                str(Path(__file__).resolve().parents[2] / "docs" / "parser-lock.json"),
            )
        )
        lock: dict[str, Any] = {}
        try:
            candidate = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(candidate, dict):
                lock = candidate
        except (OSError, json.JSONDecodeError):
            lock = {}
        locked = {
            str(item.get("adapter_id")): item
            for item in lock.get("candidates", [])
            if isinstance(item, dict) and item.get("adapter_id")
        }
        file_types = ("hwp", "hwpx", "pdf")
        adapters = []
        for adapter in self.parsers.adapters:
            candidate = locked.get(adapter.adapter_id, {})
            adapters.append(
                {
                    "adapter_id": adapter.adapter_id,
                    "runtime_version": adapter.adapter_version,
                    "supported_file_types": [
                        file_type for file_type in file_types if adapter.supports(file_type)
                    ],
                    "locked_version": candidate.get("candidate_version"),
                    "upstream": candidate.get("upstream"),
                    "source_commit": candidate.get("source_commit"),
                    "artifact_sha256": candidate.get("wheel_sha256")
                    or candidate.get("npm_tarball_sha256"),
                    "license": candidate.get("license"),
                    "status": candidate.get("status", "RUNTIME_ONLY"),
                }
            )
        return {
            "format": "ksecproof-parser-registry-v1",
            "lock_status": lock.get("status", "UNMEASURED"),
            "admission": lock.get("admission", {}),
            "adapters": adapters,
        }

    @staticmethod
    def _verdict_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        counts = {
            "COMPLIANT": 0,
            "PARTIAL": 0,
            "NON_COMPLIANT": 0,
            "UNDETERMINED": 0,
            "UNMEASURED": 0,
        }
        for item in items:
            verdict = str(item.get("verdict", "UNMEASURED"))
            counts[verdict] = counts.get(verdict, 0) + 1
        return counts

    @staticmethod
    def _overall_verdict(items: list[dict[str, Any]], *, configured: bool) -> str:
        if not configured:
            return "UNMEASURED"
        verdicts = {str(item.get("verdict")) for item in items}
        if "UNDETERMINED" in verdicts:
            return "UNDETERMINED"
        if "NON_COMPLIANT" in verdicts:
            return "NON_COMPLIANT"
        if "PARTIAL" in verdicts:
            return "PARTIAL"
        if verdicts and verdicts <= {"COMPLIANT"}:
            return "COMPLIANT"
        return "UNDETERMINED"

    def framework_results(
        self,
        project_id: UUID,
        actor_id: str,
        *,
        role: str = "operator",
        run_id: UUID | None = None,
    ) -> dict[str, Any]:
        project = self.assert_access(project_id, actor_id, role=role)
        run = self.store.runs.get(run_id) if run_id else None
        if run is not None and run.project_id != project.project_id:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        if run is None:
            runs = [item for item in self.store.runs.values() if item.project_id == project_id]
            run = max(runs, key=lambda item: item.created_at, default=None)
        assessment_items: list[ControlAssessment] = []
        if run:
            assessment_items = [
                self.store.effective_assessment(item.assessment_id)
                for item in self.store.project_assessments(run.run_id)
            ]

        catalog = self.framework_catalog()
        frameworks: list[dict[str, Any]] = []
        for definition in catalog:
            framework_id = definition["framework_id"]
            pack = self.framework_packs.get(framework_id)
            selected = framework_id in project.framework_ids
            matched = [item for item in assessment_items if item.framework_id == framework_id]
            by_control = {item.control_id: item for item in matched}
            controls: list[dict[str, Any]] = []
            if pack and selected:
                for control in pack.controls:
                    assessment = by_control.get(str(control.get("control_id", "")))
                    controls.append(
                        {
                            "control_id": control.get("control_id", ""),
                            "name": control.get("name", ""),
                            "required": bool(control.get("required", False)),
                            "verdict": assessment.verdict.value if assessment else "UNMEASURED",
                            "applicability": assessment.applicability.value
                            if assessment
                            else ("APPLICABLE" if selected else "OUT_OF_SCOPE"),
                            "review_state": assessment.review_state.value
                            if assessment
                            else "MANUAL_REVIEW_REQUIRED",
                            "assessment_id": str(assessment.assessment_id) if assessment else None,
                            "proposal_reason": assessment.proposal_reason
                            if assessment
                            else "실행된 기준팩 결과가 없습니다.",
                            "finding_ids": [str(value) for value in assessment.finding_ids]
                            if assessment
                            else [],
                            "evidence_link_ids": [
                                str(value) for value in assessment.evidence_link_ids
                            ]
                            if assessment
                            else [],
                        }
                    )
            public_definition = next(
                item for item in catalog if item["framework_id"] == framework_id
            )
            frameworks.append(
                {
                    **public_definition,
                    "selected": selected,
                    "overall_verdict": "OUT_OF_SCOPE"
                    if not selected
                    else self._overall_verdict(
                        controls, configured=pack is not None and run is not None
                    ),
                    "counts": self._verdict_counts(controls),
                    "controls": controls,
                    "run_id": str(run.run_id) if run else None,
                    "unmeasured_reason": None
                    if pack and selected
                    else (
                        "이 프로젝트에서 선택하지 않은 평가 기준입니다."
                        if not selected
                        else (
                            "승인된 실행 기준팩이 등록되지 않아 공식 기준별 준수 여부를 "
                            "산출하지 않았습니다."
                        )
                    ),
                }
            )

        common_items = [
            item for item in assessment_items if item.framework_id == COMMON_QUALITY_FRAMEWORK_ID
        ]
        common_controls = [item.model_dump(mode="json") for item in common_items]
        return {
            "project_id": str(project.project_id),
            "run_id": str(run.run_id) if run else None,
            "frameworks": frameworks,
            "common_quality_gate": {
                "framework_id": COMMON_QUALITY_FRAMEWORK_ID,
                "display_name": "공통 문서·증적 품질 게이트",
                "overall_verdict": self._overall_verdict(
                    common_controls, configured=bool(common_controls)
                ),
                "counts": self._verdict_counts(common_controls),
                "controls": common_controls,
            },
            "disclaimer": (
                "공식 인증·심사 결과가 아닙니다. 승인된 기준팩이 없는 트랙은 미측정이며, "
                "공통 품질 게이트는 기준별 준수 판정을 대신하지 않습니다."
            ),
        }

    def _flush(self) -> None:
        try:
            self.store.flush()
        except Exception as exc:
            raise ServiceError("PERSISTENCE_FAILED", "상태 저장에 실패했습니다.", 503) from exc

    def list_users(self) -> list[UserAccount]:
        return sorted(self.store.users.values(), key=lambda item: item.user_id)

    def create_user(
        self,
        actor_id: str,
        *,
        role: str,
        user_id: str,
        password: str,
        roles: list[str],
        display_name: str = "",
        expires_at: Any | None = None,
    ) -> UserAccount:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "사용자 등록은 관리자만 수행할 수 있습니다.", 403)
        user_id = user_id.strip()
        roles = list(dict.fromkeys(item.strip() for item in roles))
        if not user_id or len(user_id) > 100 or any(ord(char) < 32 for char in user_id):
            raise ServiceError("INVALID_USER_ID", "사용자 ID가 올바르지 않습니다.", 400)
        if user_id in self.store.users:
            raise ServiceError("USER_EXISTS", "이미 등록된 사용자입니다.", 409)
        if any(item not in {"operator", "reviewer", "admin", "auditor"} for item in roles):
            raise ServiceError("INVALID_ROLE", "지원하지 않는 역할입니다.", 400)
        try:
            encoded = password_hash(password)
        except ValueError as exc:
            raise ServiceError("INVALID_PASSWORD", "비밀번호가 올바르지 않습니다.", 400) from exc
        account = UserAccount(
            user_id=user_id,
            display_name=display_name,
            password_hash=encoded,
            roles=roles,  # type: ignore[arg-type]
            expires_at=expires_at,
        )
        self.store.users[user_id] = account
        self.store.audit.append(
            "USER_CREATED", actor_id, {"user_id": user_id, "roles": roles}, None
        )
        self._flush()
        return account

    def update_user(
        self,
        actor_id: str,
        user_id: str,
        *,
        role: str,
        roles: list[str] | None = None,
        display_name: str | None = None,
        password: str | None = None,
        active: bool | None = None,
        expires_at: Any | None = None,
    ) -> UserAccount:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "사용자 변경은 관리자만 수행할 수 있습니다.", 403)
        account = self.store.users.get(user_id)
        if not account:
            raise ServiceError("NOT_FOUND", "사용자를 찾을 수 없습니다.", 404)
        if roles is not None:
            normalized = list(dict.fromkeys(item.strip() for item in roles))
            if not normalized or any(
                item not in {"operator", "reviewer", "admin", "auditor"} for item in normalized
            ):
                raise ServiceError("INVALID_ROLE", "지원하지 않는 역할입니다.", 400)
            if "admin" in account.roles and "admin" not in normalized:
                active_admins = sum(
                    item.active and "admin" in item.roles
                    for item in self.store.users.values()
                    if item.user_id != user_id
                )
                if active_admins == 0:
                    raise ServiceError(
                        "LAST_ADMIN", "마지막 관리자 역할을 제거할 수 없습니다.", 409
                    )
            account.roles = normalized  # type: ignore[assignment]
        if display_name is not None:
            account.display_name = display_name
        if password is not None:
            try:
                account.password_hash = password_hash(password)
            except ValueError as exc:
                raise ServiceError(
                    "INVALID_PASSWORD", "비밀번호가 올바르지 않습니다.", 400
                ) from exc
            account.failed_login_count = 0
            account.locked_until = None
        if active is False and account.user_id == actor_id:
            raise ServiceError("SELF_LOCKOUT", "현재 사용자를 비활성화할 수 없습니다.", 409)
        if active is not None:
            account.active = active
        if expires_at is not None:
            account.expires_at = expires_at
        account.updated_at = utcnow()
        self.store.audit.append("USER_UPDATED", actor_id, {"user_id": user_id}, None)
        self._flush()
        return account

    def authenticate_user(self, user_id: str, role: str, password: str) -> bool:
        account = self.store.users.get(user_id)
        if not account:
            return False
        now = utcnow()
        if not account.active or (account.expires_at and account.expires_at <= now):
            raise ServiceError("AUTH_FAILED", "사용자 인증에 실패했습니다.", 401)
        if account.locked_until and account.locked_until > now:
            raise ServiceError("AUTH_LOCKED", "사용자 계정이 일시 잠겼습니다.", 423)
        if role not in account.roles or not verify_password(password, account.password_hash):
            account.failed_login_count += 1
            if account.failed_login_count >= 5:
                account.locked_until = now + timedelta(minutes=15)
            account.updated_at = now
            self._flush()
            raise ServiceError("AUTH_FAILED", "사용자 인증에 실패했습니다.", 401)
        if needs_rehash(account.password_hash):
            account.password_hash = password_hash(password)
        account.failed_login_count = 0
        account.locked_until = None
        account.updated_at = now
        self._flush()
        return True

    def create_retention_policy(
        self,
        actor_id: str,
        *,
        role: str,
        policy_id: str,
        name: str,
        retention_days: int,
        legal_hold: bool = False,
        destruction_requires_two_person: bool = True,
        object_deletion_enabled: bool = False,
    ) -> RetentionPolicy:
        if role != "admin":
            raise ServiceError("FORBIDDEN", "보존정책 등록은 관리자만 수행할 수 있습니다.", 403)
        if policy_id in self.store.retention_policies:
            raise ServiceError("RETENTION_POLICY_EXISTS", "이미 등록된 보존정책입니다.", 409)
        policy = RetentionPolicy(
            policy_id=policy_id,
            name=name,
            retention_days=retention_days,
            legal_hold=legal_hold,
            destruction_requires_two_person=destruction_requires_two_person,
            object_deletion_enabled=object_deletion_enabled,
            created_by=actor_id,
        )
        self.store.retention_policies[policy_id] = policy
        self.store.audit.append(
            "RETENTION_POLICY_CREATED", actor_id, {"policy_id": policy_id}, None
        )
        self._flush()
        return policy

    def get_retention_policy(
        self, project_id: UUID, actor_id: str, *, role: str
    ) -> RetentionPolicy | None:
        project = self.assert_access(project_id, actor_id, role=role)
        if not project.retention_policy_id:
            return None
        return self.store.retention_policies.get(project.retention_policy_id)

    def request_destruction(
        self,
        project_id: UUID,
        actor_id: str,
        *,
        role: str,
        reason: str,
        evidence_version_ids: list[UUID] | None = None,
    ) -> DestructionRequest:
        project = self.assert_access(project_id, actor_id, role=role)
        if role not in {"operator", "reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "파기 요청 권한이 없습니다.", 403)
        policy = self.store.retention_policies.get(project.retention_policy_id or "")
        if not policy:
            raise ServiceError(
                "RETENTION_POLICY_REQUIRED", "파기에는 프로젝트 보존정책이 필요합니다.", 409
            )
        selected_ids = list(dict.fromkeys(evidence_version_ids or []))
        project_evidence_ids = {
            item.evidence_version_id for item in self.store.project_evidence(project_id)
        }
        if any(item not in project_evidence_ids for item in selected_ids):
            raise ServiceError(
                "EVIDENCE_PROJECT_MISMATCH", "프로젝트 증적만 파기할 수 있습니다.", 400
            )
        targets = self._destruction_targets(project_id, selected_ids)
        state = "BLOCKED_LEGAL_HOLD" if policy.legal_hold else (
            "BLOCKED_RETENTION"
            if self._retention_blockers(targets, policy)
            else "REQUESTED"
        )
        item = DestructionRequest(
            project_id=project_id,
            evidence_version_ids=selected_ids,
            requested_by=actor_id,
            reason=reason,
            state=state,
        )
        self.store.destruction_requests[item.request_id] = item
        self.store.audit.append(
            "DESTRUCTION_REQUESTED",
            actor_id,
            {
                "request_id": str(item.request_id),
                "state": state,
                "evidence_version_ids": [str(value) for value in selected_ids],
                "sha256": [value.sha256 for value in targets],
            },
            project_id,
        )
        self._flush()
        return item

    def approve_destruction(
        self, request_id: UUID, actor_id: str, *, role: str
    ) -> DestructionRequest:
        item = self.store.destruction_requests.get(request_id)
        if not item:
            raise ServiceError("NOT_FOUND", "파기 요청을 찾을 수 없습니다.", 404)
        self.assert_access(item.project_id, actor_id, role=role)
        project = self.store.get_project(item.project_id)
        policy = self.store.retention_policies.get(project.retention_policy_id or "")
        if not policy:
            raise ServiceError("RETENTION_POLICY_REQUIRED", "보존정책을 찾을 수 없습니다.", 409)
        if policy.destruction_requires_two_person:
            if role not in {"reviewer", "admin"}:
                raise ServiceError("FORBIDDEN", "파기 승인은 검토자만 수행할 수 있습니다.", 403)
            if actor_id == item.requested_by:
                raise ServiceError(
                    "DESTRUCTION_APPROVAL_INVALID", "독립된 두 번째 승인이 필요합니다.", 409
                )
        elif role != "admin":
            raise ServiceError("FORBIDDEN", "단독 파기 승인은 관리자만 수행할 수 있습니다.", 403)
        if item.state == "BLOCKED_LEGAL_HOLD":
            raise ServiceError("LEGAL_HOLD", "법적 보존 상태에서는 파기할 수 없습니다.", 409)
        if item.state == "BLOCKED_RETENTION":
            blockers = self._retention_blockers(
                self._destruction_targets(item.project_id, item.evidence_version_ids), policy
            )
            if blockers:
                raise ServiceError(
                    "RETENTION_NOT_ELAPSED",
                    "보존기간이 끝나지 않은 증적은 파기할 수 없습니다.",
                    409,
                    details={"evidence_version_ids": [str(value) for value in blockers]},
                )
            item.state = "REQUESTED"
        if item.state != "REQUESTED":
            raise ServiceError(
                "DESTRUCTION_APPROVAL_INVALID", "독립된 두 번째 승인이 필요합니다.", 409
            )
        item.approved_by.append(actor_id)
        item.state = "APPROVED"
        item.approved_at = utcnow()
        self.store.audit.append(
            "DESTRUCTION_APPROVED", actor_id, {"request_id": str(request_id)}, item.project_id
        )
        self._flush()
        return item

    def execute_destruction(
        self, request_id: UUID, actor_id: str, *, role: str
    ) -> DestructionRequest:
        item = self.store.destruction_requests.get(request_id)
        if not item:
            raise ServiceError("NOT_FOUND", "파기 요청을 찾을 수 없습니다.", 404)
        self.assert_access(item.project_id, actor_id, role=role)
        if role != "admin" or item.state != "APPROVED":
            raise ServiceError(
                "DESTRUCTION_EXECUTION_INVALID", "승인된 관리자만 파기할 수 있습니다.", 409
            )
        project = self.store.get_project(item.project_id)
        policy = self.store.retention_policies.get(project.retention_policy_id or "")
        if not policy or not policy.object_deletion_enabled:
            raise ServiceError(
                "DESTRUCTION_DISABLED", "보존정책에서 객체 파기를 허용하지 않았습니다.", 409
            )
        if policy.legal_hold:
            raise ServiceError("LEGAL_HOLD", "법적 보존 상태에서는 파기할 수 없습니다.", 409)
        evidence_items = self._destruction_targets(item.project_id, item.evidence_version_ids)
        blockers = self._retention_blockers(evidence_items, policy)
        if blockers:
            raise ServiceError(
                "RETENTION_NOT_ELAPSED",
                "보존기간이 끝나지 않은 증적은 파기할 수 없습니다.",
                409,
                details={"evidence_version_ids": [str(value) for value in blockers]},
            )
        if policy.destruction_requires_two_person and (
            actor_id == item.requested_by or actor_id in item.approved_by
        ):
            raise ServiceError(
                "DESTRUCTION_APPROVAL_INVALID", "독립된 두 번째 실행자가 필요합니다.", 409
            )
        deleted_hashes: list[str] = []
        for evidence in evidence_items:
            if evidence.ingest_status != "DELETED":
                try:
                    self.store.objects.delete(evidence.object_id)
                except FileNotFoundError:
                    pass
                evidence.ingest_status = "DELETED"
            deleted_hashes.append(evidence.sha256)
        item.state = "EXECUTED"
        item.executed_at = utcnow()
        self.store.audit.append(
            "DESTRUCTION_EXECUTED",
            actor_id,
            {"request_id": str(request_id), "sha256": deleted_hashes},
            item.project_id,
        )
        self._flush()
        return item

    def _destruction_targets(
        self, project_id: UUID, evidence_version_ids: list[UUID]
    ) -> list[EvidenceVersion]:
        selected = set(evidence_version_ids)
        evidence_items = self.store.project_evidence(project_id)
        return [
            item
            for item in evidence_items
            if not selected or item.evidence_version_id in selected
        ]

    @staticmethod
    def _retention_blockers(
        evidence_items: list[EvidenceVersion], policy: RetentionPolicy
    ) -> list[UUID]:
        cutoff = utcnow() - timedelta(days=policy.retention_days)
        return [
            item.evidence_version_id for item in evidence_items if item.created_at > cutoff
        ]

    def _criteria_pack_versions_for_frameworks(self, framework_ids: list[str]) -> list[str]:
        versions: list[str] = []
        if self.criteria_pack is not None:
            versions.append(f"{self.criteria_pack.pack_id}@{self.criteria_pack.version}")
        versions.extend(
            f"{self.framework_packs[framework_id].pack_id}@{self.framework_packs[framework_id].version}"
            for framework_id in framework_ids
            if framework_id in self.framework_packs
        )
        return list(dict.fromkeys(versions))

    def create_project(self, project: Project, actor_id: str) -> Project:
        if self.criteria_pack is None:
            raise ServiceError(
                "CRITERIA_PACK_INVALID",
                "승인된 공통 기준팩이 구성되지 않았습니다.",
                503,
            )
        selected = list(dict.fromkeys(project.framework_ids or DEFAULT_FRAMEWORK_IDS))
        if any(framework_definition(item) is None for item in selected):
            raise ServiceError("INVALID_FRAMEWORK", "지원하지 않는 평가 기준입니다.", 400)
        reviewers = list(dict.fromkeys(item.strip() for item in project.reviewer_user_ids))
        if any(not item or len(item) > 100 for item in reviewers):
            raise ServiceError("INVALID_USER_ID", "검토자 사용자 ID가 올바르지 않습니다.", 400)
        if any(any(ord(char) < 32 or ord(char) == 127 for char in item) for item in reviewers):
            raise ServiceError("INVALID_USER_ID", "검토자 사용자 ID가 올바르지 않습니다.", 400)
        if any(not item.strip() or len(item) > 500 for item in project.assets):
            raise ServiceError("INVALID_ASSET", "자산 목록 항목이 올바르지 않습니다.", 400)
        if (
            os.getenv("KSECPROOF_REPORT_STAGE", "TECHNICAL_ALPHA").strip().upper()
            in {"RULES_MVP", "PILOT"}
            and project.retention_policy_id
            and project.retention_policy_id not in self.store.retention_policies
        ):
            raise ServiceError(
                "RETENTION_POLICY_NOT_FOUND",
                "프로젝트에 등록되지 않은 보존정책이 연결되어 있습니다.",
                400,
            )
        project.reviewer_user_ids = reviewers
        project.assets = list(dict.fromkeys(item.strip() for item in project.assets))
        project.framework_ids = selected
        project.criteria_pack_versions = self._criteria_pack_versions_for_frameworks(selected)
        project.owner_user_id = actor_id
        self.store.add_project(project)
        for reviewer_id in project.reviewer_user_ids:
            self.store.project_acl[project.project_id][reviewer_id] = "reviewer"
        self.store.audit.append(
            "PROJECT_CREATED", actor_id, {"project_id": str(project.project_id)}, project.project_id
        )
        self._flush()
        return project

    def update_project(
        self,
        project_id: UUID,
        actor_id: str,
        *,
        role: str = "operator",
        name: str | None = None,
        scope_statement: str | None = None,
        assessment_period_start: Any | None = None,
        assessment_period_end: Any | None = None,
        framework_ids: list[str] | None = None,
        assets: list[str] | None = None,
        data_classification: str | None = None,
        retention_policy_id: str | None = None,
        reviewer_user_ids: list[str] | None = None,
    ) -> Project:
        project = self.assert_access(project_id, actor_id, role=role)
        if role not in {"operator", "reviewer", "admin"} and actor_id != project.owner_user_id:
            raise ServiceError("FORBIDDEN", "프로젝트 수정 권한이 없습니다.", 403)
        has_runs = any(run.project_id == project_id for run in self.store.runs.values())
        period_changed = (
            assessment_period_start is not None
            and assessment_period_start != project.assessment_period.start
        ) or (
            assessment_period_end is not None
            and assessment_period_end != project.assessment_period.end
        )
        frameworks_changed = (
            framework_ids is not None and list(framework_ids) != project.framework_ids
        )
        if has_runs and (period_changed or frameworks_changed):
            raise ServiceError(
                "PROJECT_SNAPSHOT_LOCKED",
                "실행이 시작된 프로젝트의 평가기간·기준팩은 수정할 수 없습니다. "
                "새 프로젝트를 만드십시오.",
                409,
            )
        if name is not None:
            project.name = name
        if scope_statement is not None:
            project.scope_statement = scope_statement
        if period_changed:
            project.assessment_period = AssessmentPeriod(
                start=assessment_period_start or project.assessment_period.start,
                end=assessment_period_end or project.assessment_period.end,
            )
        if framework_ids is not None:
            selected = list(dict.fromkeys(framework_ids))
            if any(framework_definition(item) is None for item in selected):
                raise ServiceError("INVALID_FRAMEWORK", "지원하지 않는 평가 기준입니다.", 400)
            project.framework_ids = selected
            project.criteria_pack_versions = self._criteria_pack_versions_for_frameworks(selected)
        if assets is not None:
            normalized_assets = list(dict.fromkeys(item.strip() for item in assets))
            if any(not item or len(item) > 500 for item in normalized_assets):
                raise ServiceError("INVALID_ASSET", "자산 목록 항목이 올바르지 않습니다.", 400)
            project.assets = normalized_assets
        if data_classification is not None:
            if data_classification not in {"GENERAL", "INTERNAL", "SENSITIVE", "ORG_DEFINED"}:
                raise ServiceError(
                    "INVALID_CLASSIFICATION", "지원하지 않는 데이터 분류입니다.", 400
                )
            project.data_classification = data_classification  # type: ignore[assignment]
        if retention_policy_id is not None:
            normalized_policy_id = retention_policy_id.strip() or None
            if (
                os.getenv("KSECPROOF_REPORT_STAGE", "TECHNICAL_ALPHA").strip().upper()
                in {"RULES_MVP", "PILOT"}
                and normalized_policy_id
                and normalized_policy_id not in self.store.retention_policies
            ):
                raise ServiceError(
                    "RETENTION_POLICY_NOT_FOUND",
                    "프로젝트에 등록되지 않은 보존정책이 연결되어 있습니다.",
                    400,
                )
            project.retention_policy_id = normalized_policy_id
        if reviewer_user_ids is not None:
            reviewers = list(dict.fromkeys(item.strip() for item in reviewer_user_ids))
            if any(not item or len(item) > 100 for item in reviewers):
                raise ServiceError("INVALID_USER_ID", "검토자 사용자 ID가 올바르지 않습니다.", 400)
            project.reviewer_user_ids = reviewers
            acl = self.store.project_acl.setdefault(project_id, {})
            for reviewer_id in project.reviewer_user_ids:
                if reviewer_id:
                    acl[reviewer_id] = "reviewer"
        self.store.audit.append(
            "PROJECT_UPDATED",
            actor_id,
            {"project_id": str(project_id), "snapshot_locked": has_runs},
            project_id,
        )
        self._flush()
        return project

    def archive_project(
        self, project_id: UUID, actor_id: str, *, role: str = "operator"
    ) -> Project:
        project = self.assert_access(project_id, actor_id, role=role)
        if role not in {"operator", "admin"} and actor_id != project.owner_user_id:
            raise ServiceError("FORBIDDEN", "프로젝트 보관 권한이 없습니다.", 403)
        if project.status == "ARCHIVED":
            return project
        project.status = "ARCHIVED"
        self.store.audit.append(
            "PROJECT_ARCHIVED", actor_id, {"project_id": str(project_id)}, project_id
        )
        self._flush()
        return project

    def assert_access(self, project_id: UUID, actor_id: str, *, role: str = "operator") -> Project:
        try:
            project = self.store.get_project(project_id)
        except KeyError as exc:
            raise ServiceError("NOT_FOUND", "프로젝트를 찾을 수 없습니다.", 404) from exc
        if role == "admin" or project.owner_user_id == actor_id:
            return project
        member_role = self.store.project_acl.get(project_id, {}).get(actor_id)
        if member_role == role:
            return project
        raise ServiceError("FORBIDDEN", "프로젝트 접근 권한이 없습니다.", 403)

    def grant_member(
        self,
        project_id: UUID,
        actor_id: str,
        member_id: str,
        member_role: str,
        *,
        is_admin: bool = False,
    ) -> dict[str, str]:
        project = self.assert_access(project_id, actor_id, role="admin" if is_admin else "operator")
        if project.status == "ARCHIVED":
            raise ServiceError("PROJECT_ARCHIVED", "보관된 프로젝트는 변경할 수 없습니다.", 409)
        if actor_id != project.owner_user_id and not is_admin:
            raise ServiceError(
                "FORBIDDEN", "프로젝트 소유자 또는 관리자만 ACL을 변경할 수 있습니다.", 403
            )
        if (
            not member_id.strip()
            or len(member_id) > 100
            or any(ord(char) < 32 or ord(char) == 127 for char in member_id)
        ):
            raise ServiceError("INVALID_USER_ID", "사용자 ID가 올바르지 않습니다.", 400)
        if member_role not in {"operator", "reviewer", "auditor"}:
            raise ServiceError("INVALID_ROLE", "프로젝트 ACL 역할이 올바르지 않습니다.", 400)
        self.store.project_acl.setdefault(project_id, {})[member_id] = member_role
        self.store.audit.append(
            "PROJECT_MEMBER_GRANTED",
            actor_id,
            {"member_id": member_id, "role": member_role},
            project_id,
        )
        self._flush()
        return {"project_id": str(project_id), "user_id": member_id, "role": member_role}

    def add_evidence(
        self,
        project_id: UUID,
        actor_id: str,
        file_name: str,
        data: bytes,
        evidence_type: str,
        *,
        role: str = "operator",
        evidence_id: UUID | None = None,
        supersedes_version_id: UUID | None = None,
    ) -> EvidenceVersion:
        project = self.assert_access(project_id, actor_id, role=role)
        if project.status == "ARCHIVED":
            raise ServiceError("PROJECT_ARCHIVED", "보관된 프로젝트는 변경할 수 없습니다.", 409)
        from .safety import MAX_FILE_BYTES, antivirus_scan, quarantine_bytes

        if len(data) > MAX_FILE_BYTES:
            raise ServiceError("LIMIT_EXCEEDED", "파일 크기 한도를 초과했습니다.", 413)
        if (
            not isinstance(evidence_type, str)
            or not evidence_type.strip()
            or len(evidence_type) > 100
            or any(ord(char) < 32 or ord(char) == 127 for char in evidence_type)
        ):
            raise ServiceError("INVALID_EVIDENCE_TYPE", "증적 유형이 올바르지 않습니다.", 400)
        sha256 = sha256_bytes(data)
        try:
            with quarantine_bytes(data) as quarantine:
                quarantined = quarantine.read_bytes()
                if sha256_bytes(quarantined) != sha256:
                    raise ServiceError(
                        "QUARANTINE_HASH_MISMATCH", "격리 파일 hash가 일치하지 않습니다.", 400
                    )
                detected = detect_bytes(quarantined)
                scan_status = antivirus_scan(quarantined)
        except ServiceError:
            raise
        except Exception as exc:
            code = getattr(exc, "code", "UNSUPPORTED_FORMAT")
            raise ServiceError(code, "지원되지 않거나 안전하지 않은 파일입니다.", 400) from exc
        existing_versions = [
            item for item in self.store.project_evidence(project_id) if item.sha256 == sha256
        ]
        previous = None
        if supersedes_version_id is not None:
            previous = self.store.evidence.get(supersedes_version_id)
            if not previous or previous.project_id != project_id:
                raise ServiceError(
                    "INVALID_VERSION_LINK", "같은 프로젝트의 버전만 연결할 수 있습니다.", 400
                )
            if evidence_id is not None and evidence_id != previous.evidence_id:
                raise ServiceError(
                    "INVALID_VERSION_LINK", "evidence_id가 기존 논리 증적과 다릅니다.", 400
                )
        elif existing_versions and evidence_id is None:
            raise ServiceError(
                "DUPLICATE_EVIDENCE",
                "동일 SHA-256 증적입니다. 명시적 버전 연결 없이 다시 반입할 수 없습니다.",
                409,
            )
        safe_name = self._safe_file_name(file_name)
        if existing_versions and any(item.evidence_id != evidence_id for item in existing_versions):
            raise ServiceError(
                "INVALID_VERSION_LINK", "중복 증적의 논리 ID가 일치하지 않습니다.", 400
            )
        object_id = self.store.objects.put(data)
        version = EvidenceVersion(
            project_id=project.project_id,
            evidence_id=evidence_id or (previous.evidence_id if previous else uuid4()),
            file_name=safe_name,
            evidence_type=evidence_type or "unknown",
            object_id=object_id,
            sha256=sha256,
            size_bytes=len(data),
            scan_status=scan_status,
            encrypted=detected.encrypted,
            drm_blocked=detected.drm_blocked,
            supersedes_version_id=supersedes_version_id,
        )
        self.store.add_evidence(version)
        self.store.audit.append(
            "EVIDENCE_VERSION_ADDED",
            actor_id,
            {
                "evidence_version_id": str(version.evidence_version_id),
                "sha256": version.sha256,
                "supersedes_version_id": str(supersedes_version_id)
                if supersedes_version_id
                else None,
            },
            project.project_id,
        )
        self.metrics["evidence_uploads_total"] += 1
        self._flush()
        return version

    @staticmethod
    def _safe_file_name(file_name: str) -> str:
        safe_name = file_name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if (
            not safe_name
            or len(safe_name) > 255
            or any(ord(char) < 32 or ord(char) == 127 for char in safe_name)
        ):
            raise ServiceError("INVALID_FILE_NAME", "파일명이 올바르지 않습니다.", 400)
        return safe_name

    def _upload_path(self, session: UploadSession) -> Path:
        root = Path(self.store.upload_root).resolve()
        path = Path(session.staging_path).resolve()
        if path.parent != root or path.name != f"{session.upload_id}.part":
            raise ServiceError(
                "UPLOAD_STORAGE_INVALID", "업로드 임시 저장 경로가 올바르지 않습니다.", 503
            )
        return path

    def start_upload(
        self,
        project_id: UUID,
        actor_id: str,
        *,
        file_name: str,
        evidence_type: str,
        total_bytes: int,
        expected_sha256: str,
        chunk_size: int,
        role: str = "operator",
    ) -> UploadSession:
        project = self.assert_access(project_id, actor_id, role=role)
        if project.status == "ARCHIVED":
            raise ServiceError("PROJECT_ARCHIVED", "보관된 프로젝트는 변경할 수 없습니다.", 409)
        if total_bytes <= 0 or total_bytes > MAX_FILE_BYTES:
            raise ServiceError("LIMIT_EXCEEDED", "파일 크기 한도를 초과했거나 비어 있습니다.", 413)
        if chunk_size < 256 * 1024 or chunk_size > 16 * 1024 * 1024:
            raise ServiceError("INVALID_CHUNK_SIZE", "청크 크기는 256KiB~16MiB여야 합니다.", 400)
        if (
            not isinstance(evidence_type, str)
            or not evidence_type.strip()
            or len(evidence_type) > 100
            or any(ord(char) < 32 or ord(char) == 127 for char in evidence_type)
        ):
            raise ServiceError("INVALID_EVIDENCE_TYPE", "증적 유형이 올바르지 않습니다.", 400)
        safe_name = self._safe_file_name(file_name)
        try:
            expected = expected_sha256.strip().lower()
        except AttributeError as exc:
            raise ServiceError("INVALID_SHA256", "SHA-256 값이 올바르지 않습니다.", 400) from exc
        if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
            raise ServiceError("INVALID_SHA256", "SHA-256 값이 올바르지 않습니다.", 400)
        upload_id = uuid4()
        path = Path(self.store.upload_root) / f"{upload_id}.part"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except OSError as exc:
            raise ServiceError(
                "UPLOAD_STORAGE_FAILED", "업로드 임시 파일을 만들 수 없습니다.", 503
            ) from exc
        session = UploadSession(
            upload_id=upload_id,
            project_id=project_id,
            actor_id=actor_id,
            file_name=safe_name,
            evidence_type=evidence_type.strip(),
            total_bytes=total_bytes,
            expected_sha256=expected,
            chunk_size=chunk_size,
            staging_path=str(path),
        )
        self.store.upload_sessions[upload_id] = session
        self.store.audit.append(
            "EVIDENCE_UPLOAD_STARTED",
            actor_id,
            {"upload_id": str(upload_id), "file_name": safe_name, "total_bytes": total_bytes},
            project_id,
        )
        self._flush()
        return session

    def get_upload(
        self, upload_id: UUID, actor_id: str, *, role: str = "operator"
    ) -> UploadSession:
        session = self.store.upload_sessions.get(upload_id)
        if not session:
            raise ServiceError("NOT_FOUND", "업로드 세션을 찾을 수 없습니다.", 404)
        self.assert_access(session.project_id, actor_id, role=role)
        if role != "admin" and session.actor_id != actor_id:
            raise ServiceError("FORBIDDEN", "업로드 세션 소유자만 이어서 처리할 수 있습니다.", 403)
        return session

    def write_upload_chunk(
        self,
        upload_id: UUID,
        actor_id: str,
        data: bytes,
        *,
        start: int,
        end: int,
        total: int,
        role: str = "operator",
    ) -> UploadSession:
        session = self.get_upload(upload_id, actor_id, role=role)
        if session.status not in {"UPLOADING", "COMPLETING"}:
            raise ServiceError("UPLOAD_NOT_WRITABLE", "완료되었거나 중단된 업로드입니다.", 409)
        expected_length = end - start + 1
        if total != session.total_bytes or start < 0 or end < start or len(data) != expected_length:
            raise ServiceError(
                "UPLOAD_RANGE_INVALID", "Content-Range와 요청 본문이 일치하지 않습니다.", 400
            )
        if expected_length > session.chunk_size:
            raise ServiceError("CHUNK_TOO_LARGE", "청크 크기 한도를 초과했습니다.", 413)
        if start != session.received_bytes:
            raise ServiceError(
                "UPLOAD_OFFSET_CONFLICT",
                "다음 청크 시작 위치가 현재 저장 위치와 다릅니다.",
                409,
                details={"next_offset": session.received_bytes},
            )
        path = self._upload_path(session)
        try:
            with path.open("r+b") as stream:
                stream.seek(start)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as exc:
            raise ServiceError(
                "UPLOAD_STORAGE_FAILED", "업로드 청크를 저장할 수 없습니다.", 503
            ) from exc
        session.received_bytes = end + 1
        session.updated_at = utcnow()
        self._flush()
        return session

    def complete_upload(
        self, upload_id: UUID, actor_id: str, *, role: str = "operator"
    ) -> tuple[UploadSession, EvidenceVersion]:
        session = self.get_upload(upload_id, actor_id, role=role)
        if session.status == "COMPLETED" and session.evidence_version_id:
            version = self.store.evidence.get(session.evidence_version_id)
            if version:
                return session, version
        if session.status == "ABORTED":
            raise ServiceError("UPLOAD_ABORTED", "중단된 업로드는 완료할 수 없습니다.", 409)
        if session.received_bytes != session.total_bytes:
            raise ServiceError(
                "UPLOAD_INCOMPLETE",
                "파일 전체 청크가 아직 저장되지 않았습니다.",
                409,
                details={"next_offset": session.received_bytes},
            )
        path = self._upload_path(session)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ServiceError(
                "UPLOAD_STORAGE_FAILED", "업로드 임시 파일을 읽을 수 없습니다.", 503
            ) from exc
        if len(data) != session.total_bytes or sha256_bytes(data) != session.expected_sha256:
            session.status = "ABORTED"
            session.updated_at = utcnow()
            path.unlink(missing_ok=True)
            self._flush()
            raise ServiceError(
                "UPLOAD_HASH_MISMATCH", "업로드 파일 SHA-256이 일치하지 않습니다.", 400
            )
        session.status = "COMPLETING"
        session.updated_at = utcnow()
        self._flush()
        try:
            version = self.add_evidence(
                session.project_id,
                actor_id,
                session.file_name,
                data,
                session.evidence_type,
                role=role,
            )
        except Exception:
            session.status = "UPLOADING"
            session.updated_at = utcnow()
            self._flush()
            raise
        session.status = "COMPLETED"
        session.evidence_version_id = version.evidence_version_id
        session.updated_at = utcnow()
        path.unlink(missing_ok=True)
        self.store.audit.append(
            "EVIDENCE_UPLOAD_COMPLETED",
            actor_id,
            {"upload_id": str(upload_id), "evidence_version_id": str(version.evidence_version_id)},
            session.project_id,
        )
        self._flush()
        return session, version

    def abort_upload(
        self, upload_id: UUID, actor_id: str, *, role: str = "operator"
    ) -> UploadSession:
        session = self.get_upload(upload_id, actor_id, role=role)
        if session.status == "COMPLETED":
            return session
        self._upload_path(session).unlink(missing_ok=True)
        session.status = "ABORTED"
        session.updated_at = utcnow()
        self.store.audit.append(
            "EVIDENCE_UPLOAD_ABORTED", actor_id, {"upload_id": str(upload_id)}, session.project_id
        )
        self._flush()
        return session

    def _assessment_project(self, assessment_id: UUID) -> Project:
        assessment = self.store.assessments.get(assessment_id)
        if not assessment:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        run = self.store.runs.get(assessment.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        return self.store.get_project(run.project_id)

    def add_user_evidence_link(
        self,
        assessment_id: UUID,
        actor_id: str,
        *,
        evidence_version_id: UUID,
        locator: Any,
        quote: str,
        relation: str = "SUPPORTS",
        score: float | None = None,
        role: str = "reviewer",
    ) -> EvidenceLink:
        project = self._assessment_project(assessment_id)
        self.assert_access(project.project_id, actor_id, role=role)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "근거 링크 변경은 검토자만 수행할 수 있습니다.", 403)
        evidence = self.store.evidence.get(evidence_version_id)
        if not evidence or evidence.project_id != project.project_id:
            raise ServiceError("NOT_FOUND", "같은 프로젝트의 증적 버전이 아닙니다.", 404)
        if relation not in {"SUPPORTS", "CONTRADICTS", "CONTEXT"}:
            raise ServiceError("INVALID_EVIDENCE_RELATION", "지원하지 않는 근거 관계입니다.", 400)
        if not quote.strip() or len(quote) > 5000:
            raise ServiceError("INVALID_QUOTE", "근거 인용은 1~5000자여야 합니다.", 400)
        if not locator.points_to_source():
            raise ServiceError("INVALID_LOCATOR", "근거 링크에는 원본 위치가 필요합니다.", 400)
        block = self._source_block_for_link(evidence_version_id, locator)
        if not self._quote_matches_source(block.raw_text, quote):
            raise ServiceError(
                "INVALID_QUOTE",
                "근거 인용이 선택한 원본 위치의 내용과 일치하지 않습니다.",
                409,
            )
        link = EvidenceLink(
            control_id=self.store.assessments[assessment_id].control_id,
            evidence_version_id=evidence_version_id,
            locator=locator,
            quote=quote,
            relation=relation,  # type: ignore[arg-type]
            score=score,
            origin="USER",
            created_by=actor_id,
        )
        self.store.links[link.link_id] = link
        self.store.assessments[assessment_id].evidence_link_ids.append(link.link_id)
        self.store.audit.append(
            "EVIDENCE_LINK_ADDED",
            actor_id,
            {"assessment_id": str(assessment_id), "link_id": str(link.link_id)},
            project.project_id,
        )
        self._flush()
        return link

    def update_evidence_link(
        self,
        link_id: UUID,
        actor_id: str,
        *,
        role: str = "reviewer",
        quote: str | None = None,
        relation: str | None = None,
        score: float | None = None,
        locked: bool | None = None,
        excluded: bool | None = None,
    ) -> EvidenceLink:
        link = self.store.links.get(link_id)
        if not link:
            raise ServiceError("NOT_FOUND", "근거 링크를 찾을 수 없습니다.", 404)
        assessment = next(
            (item for item in self.store.assessments.values() if link_id in item.evidence_link_ids),
            None,
        )
        if not assessment:
            raise ServiceError("NOT_FOUND", "근거 링크의 평가를 찾을 수 없습니다.", 404)
        project = self._assessment_project(assessment.assessment_id)
        self.assert_access(project.project_id, actor_id, role=role)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "근거 링크 변경은 검토자만 수행할 수 있습니다.", 403)
        if link.locked and role != "admin":
            raise ServiceError(
                "EVIDENCE_LINK_LOCKED", "잠금된 근거 링크는 변경할 수 없습니다.", 409
            )
        if quote is not None:
            if not quote.strip() or len(quote) > 5000:
                raise ServiceError("INVALID_QUOTE", "근거 인용은 1~5000자여야 합니다.", 400)
            block = self._source_block_for_link(link.evidence_version_id, link.locator)
            if not self._quote_matches_source(block.raw_text, quote):
                raise ServiceError(
                    "INVALID_QUOTE",
                    "근거 인용이 선택한 원본 위치의 내용과 일치하지 않습니다.",
                    409,
                )
            link.quote = quote
        if relation is not None:
            if relation not in {"SUPPORTS", "CONTRADICTS", "CONTEXT"}:
                raise ServiceError(
                    "INVALID_EVIDENCE_RELATION", "지원하지 않는 근거 관계입니다.", 400
                )
            link.relation = relation  # type: ignore[assignment]
        if score is not None:
            link.score = score
        if locked is not None:
            if locked is False and role != "admin":
                raise ServiceError(
                    "EVIDENCE_LINK_UNLOCK_FORBIDDEN",
                    "잠금 해제는 관리자만 수행할 수 있습니다.",
                    403,
                )
            link.locked = locked
        if excluded is not None:
            link.excluded = excluded
        self.store.audit.append(
            "EVIDENCE_LINK_UPDATED",
            actor_id,
            {"link_id": str(link_id), "locked": link.locked},
            project.project_id,
        )
        self._flush()
        return link

    def create_remediation(
        self,
        finding_id: UUID,
        actor_id: str,
        *,
        assignee_id: str,
        due_date: Any | None,
        request_text: str,
        required_evidence_type: str | None = None,
        role: str = "reviewer",
    ) -> RemediationRequest:
        finding = self.store.findings.get(finding_id)
        if not finding:
            raise ServiceError("NOT_FOUND", "Finding을 찾을 수 없습니다.", 404)
        assessment = next(
            (item for item in self.store.assessments.values() if finding_id in item.finding_ids),
            None,
        )
        if not assessment:
            raise ServiceError("NOT_FOUND", "Finding의 평가를 찾을 수 없습니다.", 404)
        project = self._assessment_project(assessment.assessment_id)
        self.assert_access(project.project_id, actor_id, role=role)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "보완요청은 검토자만 생성할 수 있습니다.", 403)
        remediation = RemediationRequest(
            project_id=project.project_id,
            finding_id=finding_id,
            assignee_id=assignee_id,
            due_date=due_date,
            request_text=request_text,
            required_evidence_type=required_evidence_type,
            created_by=actor_id,
        )
        self.store.remediations[remediation.remediation_id] = remediation
        self.store.audit.append(
            "REMEDIATION_REQUESTED",
            actor_id,
            {"finding_id": str(finding_id), "remediation_id": str(remediation.remediation_id)},
            project.project_id,
        )
        self._flush()
        return remediation

    def update_remediation(
        self,
        remediation_id: UUID,
        actor_id: str,
        *,
        role: str,
        response_text: str | None = None,
        response_evidence_version_ids: list[UUID] | None = None,
        state: str | None = None,
        resolution_reason: str | None = None,
    ) -> RemediationRequest:
        remediation = self.store.remediations.get(remediation_id)
        if not remediation:
            raise ServiceError("NOT_FOUND", "보완요청을 찾을 수 없습니다.", 404)
        self.assert_access(remediation.project_id, actor_id, role=role)
        if response_text is not None or response_evidence_version_ids is not None:
            if actor_id != remediation.assignee_id and role not in {"reviewer", "admin"}:
                raise ServiceError("FORBIDDEN", "보완요청 답변 권한이 없습니다.", 403)
            if response_text is not None:
                remediation.response_text = response_text
            if response_evidence_version_ids is not None:
                for version_id in response_evidence_version_ids:
                    evidence = self.store.evidence.get(version_id)
                    if not evidence or evidence.project_id != remediation.project_id:
                        raise ServiceError(
                            "INVALID_VERSION_LINK",
                            "같은 프로젝트의 증적만 답변에 연결할 수 있습니다.",
                            400,
                        )
                remediation.response_evidence_version_ids = response_evidence_version_ids
            if state is None:
                state = "RESPONDED"
        if state is not None and state == "RESPONDED":
            if not (remediation.response_text or remediation.response_evidence_version_ids):
                raise ServiceError(
                    "REMEDIATION_RESPONSE_REQUIRED",
                    "답변 상태에는 답변 또는 답변 증적이 필요합니다.",
                    409,
                )
            if actor_id != remediation.assignee_id and role not in {"reviewer", "admin"}:
                raise ServiceError("FORBIDDEN", "보완요청 답변 권한이 없습니다.", 403)
            remediation.state = "RESPONDED"
        elif state is not None:
            if state not in {"RESOLVED", "PARTIALLY_RESOLVED", "UNRESOLVED", "CANCELLED"}:
                raise ServiceError(
                    "INVALID_REMEDIATION_STATE", "지원하지 않는 보완요청 상태입니다.", 400
                )
            if role not in {"reviewer", "admin"}:
                raise ServiceError("FORBIDDEN", "보완요청 종결은 검토자만 수행할 수 있습니다.", 403)
            if state != "CANCELLED" and not (resolution_reason or "").strip():
                raise ServiceError(
                    "REMEDIATION_REASON_REQUIRED", "보완요청 종결 사유가 필요합니다.", 409
                )
            remediation.state = state  # type: ignore[assignment]
            remediation.resolution_reason = resolution_reason
        remediation.updated_at = utcnow()
        self.store.audit.append(
            "REMEDIATION_UPDATED",
            actor_id,
            {"remediation_id": str(remediation_id), "state": remediation.state},
            remediation.project_id,
        )
        self._flush()
        return remediation

    def _loaded_packs(self, project: Project) -> list[tuple[str, Any]]:
        packs: list[tuple[str, Any]] = []
        if self.criteria_pack is not None:
            packs.append((COMMON_QUALITY_FRAMEWORK_ID, self.criteria_pack))
        packs.extend(
            (framework_id, self.framework_packs[framework_id])
            for framework_id in project.framework_ids
            if framework_id in self.framework_packs
        )
        return packs

    def _assert_criteria_executable(self, project: Project) -> None:
        production = os.getenv("KSECPROOF_ENV", "development") == "production"
        try:
            trusted = (
                trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
                if production
                else None
            )
        except (TypeError, ValueError) as exc:
            raise ServiceError(
                "CRITERIA_NOT_EXECUTABLE",
                "기준팩 신뢰키 구성을 확인할 수 없어 실행할 수 없습니다.",
                503,
                details={"governance_errors": [str(exc)]},
            ) from exc

        blocked: dict[str, Any] = {}
        expected_versions = self._criteria_pack_versions_for_frameworks(project.framework_ids)
        if self.criteria_pack is None:
            blocked["common-document-quality"] = {
                "status": "NOT_CONFIGURED",
                "governance_errors": ["common criteria pack is not loaded"],
            }
        for framework_id in project.framework_ids:
            if framework_id not in self.framework_packs:
                blocked[f"framework:{framework_id}"] = {
                    "status": self.framework_pack_errors.get(framework_id, "NOT_CONFIGURED"),
                    "governance_errors": ["selected framework criteria pack is not loaded"],
                }
        if project.criteria_pack_versions != expected_versions:
            blocked["criteria_pack_snapshot"] = {
                "expected": expected_versions,
                "actual": project.criteria_pack_versions,
                "governance_errors": [
                    "project criteria pack snapshot does not match selected tracks"
                ],
            }
        for key in expected_versions:
            lifecycle_state = self.store.criteria_pack_lifecycle.get(key, "REGISTERED")
            pack_id, separator, version = key.rpartition("@")
            if not separator or not pack_id or not version:
                blocked[key] = {
                    "lifecycle_state": lifecycle_state,
                    "governance_errors": ["criteria pack key is invalid"],
                }
                continue
            if self.criteria_registry.is_retired(pack_id, version):
                lifecycle_state = "RETIRED"
            if lifecycle_state in {"RETIRED", "REVOKED", "ARCHIVED"}:
                blocked[key] = {"lifecycle_state": lifecycle_state}
                continue
            try:
                status = self.criteria_registry.status(
                    pack_id,
                    version,
                    development=not production,
                    trusted_public_keys=trusted,
                    require_trusted_signature=production,
                )
            except CriteriaRegistryError as exc:
                blocked[key] = {
                    "lifecycle_state": lifecycle_state,
                    "governance_errors": [str(exc)],
                }
                continue
            if not status.activation_allowed:
                blocked[key] = {
                    "lifecycle_state": lifecycle_state,
                    "governance_errors": list(status.errors),
                }
        if blocked:
            raise ServiceError(
                "CRITERIA_NOT_EXECUTABLE",
                "선택 기준팩이 누락되었거나 실행 스냅샷과 일치하지 않아 실행할 수 없습니다.",
                409,
                details={"criteria_pack_lifecycle": blocked},
            )

    def run_project(
        self,
        project_id: UUID,
        actor_id: str,
        idempotency_key: str | None = None,
        *,
        role: str = "operator",
        selected_control_ids: list[str] | None = None,
        parent_run_id: UUID | None = None,
        retry_of_run_id: UUID | None = None,
    ) -> AssessmentRun:
        project = self.assert_access(project_id, actor_id, role=role)
        if project.status == "ARCHIVED":
            raise ServiceError("PROJECT_ARCHIVED", "보관된 프로젝트는 실행할 수 없습니다.", 409)
        self._assert_criteria_executable(project)
        report_stage = self.report_stage()
        if report_stage in {"RULES_MVP", "PILOT"}:
            if not project.reviewer_user_ids:
                raise ServiceError(
                    "PROJECT_REVIEWER_REQUIRED",
                    "Rules MVP/Pilot 실행에는 검토자가 필요합니다.",
                    409,
                )
            if not project.retention_policy_id:
                raise ServiceError(
                    "PROJECT_RETENTION_POLICY_REQUIRED",
                    "Rules MVP/Pilot 실행에는 보존정책이 필요합니다.",
                    409,
                )
            if os.getenv("KSECPROOF_PARSER_MODE", "inprocess") != "isolated":
                raise ServiceError(
                    "PARSER_ISOLATION_REQUIRED",
                    "Rules MVP/Pilot 실행에는 격리 parser worker가 필요합니다.",
                    503,
                )
            if not os.getenv("KSECPROOF_PARSER_QUEUE_ROOT") and not os.getenv(
                "KSECPROOF_PARSER_COMMAND"
            ):
                raise ServiceError(
                    "PARSER_WORKER_NOT_CONFIGURED",
                    "격리 parser worker 경로가 설정되지 않았습니다.",
                    503,
                )
            if not self.store.objects.require_encryption:
                raise ServiceError(
                    "OBJECT_ENCRYPTION_REQUIRED",
                    "Rules MVP/Pilot 실행에는 암호화 객체 저장소가 필요합니다.",
                    503,
                )
            if project.retention_policy_id not in self.store.retention_policies:
                raise ServiceError(
                    "RETENTION_POLICY_NOT_FOUND",
                    "프로젝트에 등록되지 않은 보존정책이 연결되어 있습니다.",
                    409,
                )
        selected = list(dict.fromkeys(item.strip() for item in (selected_control_ids or [])))
        if any(not item for item in selected):
            raise ServiceError("INVALID_CONTROL_SELECTION", "통제 ID가 올바르지 않습니다.", 400)
        available = {
            str(control.get("control_id"))
            for _framework_id, pack in self._loaded_packs(project)
            for control in pack.controls
        }
        unknown = sorted(set(selected) - available)
        if unknown:
            raise ServiceError(
                "INVALID_CONTROL_SELECTION",
                "프로젝트 기준팩에 없는 통제가 선택되었습니다.",
                400,
                details={"unknown_control_ids": unknown},
            )
        if parent_run_id is not None:
            parent = self.store.runs.get(parent_run_id)
            if not parent or parent.project_id != project.project_id:
                raise ServiceError(
                    "INVALID_PARENT_RUN", "같은 프로젝트의 부모 실행이 필요합니다.", 400
                )
            if parent.state != "SUCCEEDED":
                raise ServiceError(
                    "INVALID_PARENT_RUN",
                    "완료된 실행만 재평가 기준으로 사용할 수 있습니다.",
                    409,
                )
        selection_key = ",".join(sorted(selected))
        parent_key = str(parent_run_id) if parent_run_id else ""
        idem = (
            f"run:{project_id}:{actor_id}:{idempotency_key}:{selection_key}:{parent_key}"
            if idempotency_key
            else None
        )
        if idem and idem in self.store.idempotency:
            return self.store.idempotency[idem]
        if getattr(self.store, "queue_runs", False):
            run = AssessmentRun(
                project_id=project.project_id,
                idempotency_key=idempotency_key,
                state="PENDING",
                framework_ids=list(project.framework_ids),
                selected_control_ids=selected,
                parent_run_id=parent_run_id,
                retry_of_run_id=retry_of_run_id,
            )
            self.store.add_run(run)
            self.store.audit.append(
                "RUN_QUEUED",
                actor_id,
                {"run_id": str(run.run_id), "state": run.state},
                project.project_id,
            )
            if idem:
                self.store.idempotency[idem] = run
            try:
                queue = getattr(self.store, "queue_run", None)
                if queue:
                    queue(run.run_id, actor_id, role)
                else:
                    self.store.enqueue_run(run.run_id, actor_id, role)  # type: ignore[attr-defined]
            except Exception as exc:
                self.store.runs.pop(run.run_id, None)
                raise ServiceError(
                    "QUEUE_UNAVAILABLE", "실행 큐에 등록할 수 없습니다.", 503
                ) from exc
            self._flush()
            return run
        run = AssessmentRun(
            project_id=project.project_id,
            idempotency_key=idempotency_key,
            state="RUNNING",
            framework_ids=list(project.framework_ids),
            selected_control_ids=selected,
            parent_run_id=parent_run_id,
            retry_of_run_id=retry_of_run_id,
        )
        self.store.add_run(run)
        return self._execute_run(run, actor_id, idem)

    def execute_run(self, run_id: UUID, actor_id: str, *, role: str = "operator") -> AssessmentRun:
        run = self.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        self.assert_access(run.project_id, actor_id, role=role)
        if run.state == "CANCELLED":
            return run
        return self._execute_run(run, actor_id, None)

    def cancel_run(self, run_id: UUID, actor_id: str, *, role: str = "operator") -> AssessmentRun:
        run = self.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        project = self.assert_access(run.project_id, actor_id, role=role)
        if role not in {"operator", "admin"} and actor_id != project.owner_user_id:
            raise ServiceError("FORBIDDEN", "실행 취소 권한이 없습니다.", 403)
        if run.state in {"SUCCEEDED", "FAILED_PERMANENT", "CANCELLED"}:
            raise ServiceError(
                "RUN_NOT_CANCELLABLE", "현재 실행 상태에서는 취소할 수 없습니다.", 409
            )
        run.cancelled_by = actor_id
        run.cancel_requested_at = utcnow()
        if run.state == "PENDING":
            run.state = "CANCELLED"
            run.finished_at = run.cancel_requested_at
        else:
            run.state = "CANCEL_REQUESTED"
        self.store.audit.append(
            "RUN_CANCEL_REQUESTED",
            actor_id,
            {"run_id": str(run_id), "state": run.state},
            project.project_id,
        )
        self._flush()
        return run

    def retry_run(self, run_id: UUID, actor_id: str, *, role: str = "operator") -> AssessmentRun:
        run = self.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        project = self.assert_access(run.project_id, actor_id, role=role)
        if run.state not in {"FAILED_PERMANENT", "CANCELLED"}:
            raise ServiceError("RUN_NOT_RETRYABLE", "실패·취소된 실행만 재시도할 수 있습니다.", 409)
        retry = self.run_project(
            project.project_id,
            actor_id,
            role=role,
            selected_control_ids=run.selected_control_ids,
            retry_of_run_id=run.run_id,
        )
        self.store.audit.append(
            "RUN_RETRIED",
            actor_id,
            {"run_id": str(retry.run_id), "retry_of_run_id": str(run_id)},
            project.project_id,
        )
        self._flush()
        return retry

    def project_summary(
        self, project_id: UUID, actor_id: str, *, role: str = "operator"
    ) -> dict[str, Any]:
        project = self.assert_access(project_id, actor_id, role=role)
        runs = [item for item in self.store.runs.values() if item.project_id == project_id]
        run_ids = {item.run_id for item in runs}
        assessments = [
            self.store.effective_assessment(item.assessment_id)
            for item in self.store.assessments.values()
            if item.run_id in run_ids
        ]
        return {
            "project": project.model_dump(mode="json", exclude={"owner_user_id"}),
            "counts": {
                "evidence": len(self.store.project_evidence(project_id)),
                "parsed": sum(
                    item.parse_state == ParseState.PARSED
                    for item in self.store.project_evidence(project_id)
                ),
                "runs": len(runs),
                "assessments": len(assessments),
                "manual_review": sum(
                    item.review_state == ReviewState.MANUAL_REVIEW_REQUIRED for item in assessments
                ),
                "findings": sum(bool(item.finding_ids) for item in assessments),
            },
            "latest_run": max(runs, key=lambda item: item.created_at).model_dump(mode="json")
            if runs
            else None,
        }

    def update_finding(
        self,
        finding_id: UUID,
        actor_id: str,
        *,
        role: str,
        state: str | None = None,
        assignee_id: str | None = None,
        due_date: Any | None = None,
    ) -> Any:
        finding = self.store.findings.get(finding_id)
        if not finding:
            raise ServiceError("NOT_FOUND", "Finding을 찾을 수 없습니다.", 404)
        assessment = next(
            (item for item in self.store.assessments.values() if finding_id in item.finding_ids),
            None,
        )
        if not assessment:
            raise ServiceError("NOT_FOUND", "Finding의 평가를 찾을 수 없습니다.", 404)
        project = self._assessment_project(assessment.assessment_id)
        self.assert_access(project.project_id, actor_id, role=role)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "Finding 변경은 검토자만 수행할 수 있습니다.", 403)
        if state is not None:
            if state not in {"OPEN", "ACKNOWLEDGED", "RESOLVED", "WONT_FIX"}:
                raise ServiceError(
                    "INVALID_FINDING_STATE", "지원하지 않는 Finding 상태입니다.", 400
                )
            finding.state = state  # type: ignore[assignment]
        if assignee_id is not None:
            finding.assignee_id = assignee_id.strip() or None
        if due_date is not None:
            finding.due_date = due_date
        finding.updated_at = utcnow()
        self.store.audit.append(
            "FINDING_UPDATED",
            actor_id,
            {"finding_id": str(finding_id), "state": finding.state},
            project.project_id,
        )
        self._flush()
        return finding

    def _read_verified_evidence(self, evidence: EvidenceVersion) -> bytes:
        try:
            data = self.store.objects.read(evidence.object_id)
        except Exception as exc:
            raise ServiceError("OBJECT_READ_FAILED", "증적 원본을 읽을 수 없습니다.", 503) from exc
        if sha256_bytes(data) != evidence.sha256:
            raise ServiceError(
                "OBJECT_HASH_MISMATCH", "증적 원본 hash가 저장된 값과 다릅니다.", 503
            )
        return data

    def _execute_run(self, run: AssessmentRun, actor_id: str, idem: str | None) -> AssessmentRun:
        if run.state in {"CANCEL_REQUESTED", "CANCELLED"}:
            run.state = "CANCELLED"
            run.finished_at = run.finished_at or utcnow()
            self._flush()
            return run
        try:
            return self._execute_run_body(run, actor_id, idem)
        except ServiceError as exc:
            if run.state == "CANCEL_REQUESTED":
                run.state = "CANCELLED"
                run.finished_at = utcnow()
                self.store.audit.append(
                    "RUN_CANCELLED",
                    actor_id,
                    {"run_id": str(run.run_id)},
                    run.project_id,
                )
                self._flush()
                return run
            self._mark_run_failed(run, actor_id, "RUN_FAILED")
            raise exc
        except Exception as exc:
            self._mark_run_failed(run, actor_id, "RUN_FAILED")
            raise ServiceError("RUN_FAILED", "실행 중 오류가 발생했습니다.", 500) from exc

    def _mark_run_failed(self, run: AssessmentRun, actor_id: str, error_code: str) -> None:
        run.state = "FAILED_PERMANENT"
        run.error_code = error_code
        run.finished_at = utcnow()
        self.store.audit.append(
            "RUN_FAILED",
            actor_id,
            {"run_id": str(run.run_id), "state": run.state, "error_code": error_code},
            run.project_id,
        )
        self._flush()

    @staticmethod
    def _parser_failure(evidence_version_id: UUID, code: str, message: str) -> ParseArtifact:
        return ParseArtifact(
            evidence_version_id=evidence_version_id,
            detected_type="unknown",
            state=ParseState.FAILED,
            adapter_id="isolated-parser-worker",
            adapter_version="1.0.0",
            warnings=[
                IRWarning(
                    code=code,
                    severity=WarningSeverity.ERROR,
                    message=message,
                    recoverable=False,
                    review_policy="RUN_BLOCK",
                )
            ],
            error_code=code,
        )

    def _parse_evidence(
        self,
        data: bytes,
        evidence_version_id: UUID,
        file_name: str,
        object_id: UUID | None = None,
        expected_sha256: str | None = None,
    ) -> ParseArtifact:
        if expected_sha256 and sha256_bytes(data) != expected_sha256:
            return self._parser_failure(
                evidence_version_id,
                "OBJECT_HASH_MISMATCH",
                "parser 입력의 원본 hash가 저장된 값과 다릅니다.",
            )
        if os.getenv("KSECPROOF_PARSER_MODE", "inprocess") != "isolated":
            artifact = self.parsers.parse(
                data, evidence_version_id=evidence_version_id, file_name=file_name
            )
            return self._validate_parser_artifact(artifact, data, evidence_version_id, file_name)
        queue_root = os.getenv("KSECPROOF_PARSER_QUEUE_ROOT")
        if queue_root:
            self.metrics["external_parser_attempts_total"] = (
                self.metrics.get("external_parser_attempts_total", 0) + 1
            )
            if object_id is None:
                return self._parser_failure(
                    evidence_version_id,
                    "PARSER_QUEUE_OBJECT_REQUIRED",
                    "격리 parser queue에는 객체 식별자가 필요합니다.",
                )
            try:
                artifact = submit_parse(
                    queue_root,
                    object_id=object_id,
                    evidence_version_id=evidence_version_id,
                    file_name=file_name,
                    expected_sha256=expected_sha256,
                    timeout_seconds=120.0,
                )
            except TimeoutError:
                return self._parser_failure(
                    evidence_version_id,
                    "PARSER_TIMEOUT",
                    "격리 parser worker가 시간 제한을 초과했습니다.",
                )
            except (ParserIPCError, OSError, ValueError):
                return self._parser_failure(
                    evidence_version_id,
                    "PARSER_WORKER_FAILED",
                    "격리 parser worker 결과가 올바르지 않습니다.",
                )
            return self._validate_parser_artifact(artifact, data, evidence_version_id, file_name)
        command = os.getenv("KSECPROOF_PARSER_COMMAND")
        self.metrics["external_parser_attempts_total"] = (
            self.metrics.get("external_parser_attempts_total", 0) + 1
        )
        if not command:
            return self._parser_failure(
                evidence_version_id,
                "PARSER_WORKER_NOT_CONFIGURED",
                "격리 parser worker 명령이 설정되지 않았습니다.",
            )
        try:
            args = shlex.split(command)
            if not args:
                raise ValueError("empty parser command")
            with tempfile.TemporaryDirectory(prefix="ksecproof-parser-input-") as directory:
                source = tempfile.NamedTemporaryFile(
                    mode="wb",
                    suffix=f"-{file_name.replace(chr(92), '/').rsplit('/', 1)[-1]}",
                    dir=directory,
                    delete=False,
                )
                try:
                    source.write(data)
                    source.close()
                    result = subprocess.run(
                        args
                        + [
                            source.name,
                            "--evidence-version-id",
                            str(evidence_version_id),
                            "--file-name",
                            Path(file_name).name,
                        ],
                        capture_output=True,
                        check=False,
                        timeout=120,
                        cwd=directory,
                        env={
                            "PATH": os.getenv("PATH", ""),
                            "KSECPROOF_ENV": os.getenv("KSECPROOF_ENV", "development"),
                            "KSECPROOF_RHWP_COMMAND": os.getenv("KSECPROOF_RHWP_COMMAND", ""),
                            "KSECPROOF_RHWP_SHADOW_COMMAND": os.getenv(
                                "KSECPROOF_RHWP_SHADOW_COMMAND", ""
                            ),
                            "KSECPROOF_KORDOC_PDF_SHADOW_COMMAND": os.getenv(
                                "KSECPROOF_KORDOC_PDF_SHADOW_COMMAND", ""
                            ),
                            "KSECPROOF_PDF_SHADOW_COMMAND": os.getenv(
                                "KSECPROOF_PDF_SHADOW_COMMAND", ""
                            ),
                            "KSECPROOF_SHADOW_PARSE_MODE": os.getenv(
                                "KSECPROOF_SHADOW_PARSE_MODE", "risk"
                            ),
                            "KSECPROOF_SHADOW_SAMPLE_RATE": os.getenv(
                                "KSECPROOF_SHADOW_SAMPLE_RATE", "0.10"
                            ),
                            "KSECPROOF_RENDER_CROSSCHECK_ENABLED": os.getenv(
                                "KSECPROOF_RENDER_CROSSCHECK_ENABLED", "0"
                            ),
                            "KSECPROOF_KORDOC_PACKAGE": os.getenv("KSECPROOF_KORDOC_PACKAGE", ""),
                            "KSECPROOF_RHWP_UPSTREAM_COMMIT": os.getenv(
                                "KSECPROOF_RHWP_UPSTREAM_COMMIT", ""
                            ),
                            "KSECPROOF_RHWP_ARTIFACT_SHA256": os.getenv(
                                "KSECPROOF_RHWP_ARTIFACT_SHA256", ""
                            ),
                            "KSECPROOF_KORDOC_UPSTREAM_COMMIT": os.getenv(
                                "KSECPROOF_KORDOC_UPSTREAM_COMMIT", ""
                            ),
                            "KSECPROOF_KORDOC_ARTIFACT_SHA256": os.getenv(
                                "KSECPROOF_KORDOC_ARTIFACT_SHA256", ""
                            ),
                            "KSECPROOF_OCR_ENABLED": os.getenv("KSECPROOF_OCR_ENABLED", "0"),
                            "KSECPROOF_OCR_LANG": os.getenv("KSECPROOF_OCR_LANG", "kor+eng"),
                            "KSECPROOF_OCR_DPI": os.getenv("KSECPROOF_OCR_DPI", "200"),
                            "KSECPROOF_OCR_PSM": os.getenv("KSECPROOF_OCR_PSM", "3"),
                            "KSECPROOF_OCR_TESSERACT": os.getenv("KSECPROOF_OCR_TESSERACT", ""),
                            "KSECPROOF_OCR_PDFTOPPM": os.getenv("KSECPROOF_OCR_PDFTOPPM", ""),
                            "KSECPROOF_OCR_TESSDATA_PREFIX": os.getenv(
                                "KSECPROOF_OCR_TESSDATA_PREFIX", ""
                            ),
                            "KSECPROOF_OCR_PAGE_TIMEOUT_SECONDS": os.getenv(
                                "KSECPROOF_OCR_PAGE_TIMEOUT_SECONDS", "30"
                            ),
                            "KSECPROOF_OCR_TOTAL_TIMEOUT_SECONDS": os.getenv(
                                "KSECPROOF_OCR_TOTAL_TIMEOUT_SECONDS", "600"
                            ),
                            "KSECPROOF_OCR_CONFIDENCE_THRESHOLD": os.getenv(
                                "KSECPROOF_OCR_CONFIDENCE_THRESHOLD", "0.75"
                            ),
                            "KSECPROOF_OCR_ENGINE_VERSION": os.getenv(
                                "KSECPROOF_OCR_ENGINE_VERSION", ""
                            ),
                            "KSECPROOF_SHADOW_LD_PRELOAD": os.getenv(
                                "KSECPROOF_SHADOW_LD_PRELOAD", ""
                            ),
                        },
                    )
                finally:
                    source.close()
                if len(result.stdout) > 64 * 1024 * 1024:
                    raise ValueError("parser output exceeds the contract limit")
                artifact = ParseArtifact.model_validate(json.loads(result.stdout.decode("utf-8")))
                if artifact.evidence_version_id != evidence_version_id:
                    return self._parser_failure(
                        evidence_version_id,
                        "PARSER_CONTRACT_INVALID",
                        "parser 결과의 evidence 식별자가 일치하지 않습니다.",
                    )
                return self._validate_parser_artifact(
                    artifact, data, evidence_version_id, file_name
                )
        except subprocess.TimeoutExpired:
            return self._parser_failure(
                evidence_version_id,
                "PARSER_TIMEOUT",
                "격리 parser worker가 시간 제한을 초과했습니다.",
            )
        except Exception:
            return self._parser_failure(
                evidence_version_id,
                "PARSER_WORKER_FAILED",
                "격리 parser worker 결과가 올바르지 않습니다.",
            )

    @staticmethod
    def _validate_parser_artifact(
        artifact: ParseArtifact,
        data: bytes,
        evidence_version_id: UUID,
        file_name: str,
    ) -> ParseArtifact:
        if artifact.evidence_version_id != evidence_version_id:
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_CONTRACT_INVALID",
                "parser 결과의 evidence 식별자가 일치하지 않습니다.",
            )
        try:
            detected = detect_bytes(data).file_type
        except Exception:
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_SOURCE_INVALID",
                "parser 원본의 포맷을 다시 확인할 수 없습니다.",
            )
        if artifact.state != ParseState.FAILED and artifact.detected_type != detected:
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_CONTRACT_INVALID",
                "parser 결과의 파일 유형이 원본과 다릅니다.",
            )
        if artifact.state != ParseState.PARSED:
            return artifact
        ir = artifact.ir
        if ir is None or ir.evidence_version_id != evidence_version_id:
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_CONTRACT_INVALID",
                "PARSED parser 결과에 DocumentIR이 없습니다.",
            )
        if (
            ir.source.sha256 != sha256_bytes(data)
            or ir.source.size_bytes != len(data)
            or ir.source.file_name != Path(file_name).name
            or ir.source.file_type != detected
            or ir.canonical_hash != canonical_ir_hash(ir)
        ):
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_SOURCE_BINDING_FAILED",
                "DocumentIR이 업로드 원본과 암호학적으로 일치하지 않습니다.",
            )
        try:
            validate_schema("document-ir-1.1.schema.json", ir.model_dump(mode="json"))
        except SchemaValidationError:
            return KSecProofService._parser_failure(
                evidence_version_id,
                "DOCUMENT_IR_SCHEMA_INVALID",
                "DocumentIR이 버전별 JSON Schema를 통과하지 못했습니다.",
            )
        if any(
            not block.provenance.parser_id or not block.provenance.extraction_path
            for block in ir.blocks
        ):
            return KSecProofService._parser_failure(
                evidence_version_id,
                "PARSER_PROVENANCE_INVALID",
                "DocumentIR block provenance가 없습니다.",
            )
        return artifact

    def _execute_run_body(
        self, run: AssessmentRun, actor_id: str, idem: str | None
    ) -> AssessmentRun:
        project = self.store.get_project(run.project_id)
        run.state = "RUNNING"
        self.metrics["runs_total"] += 1
        self._flush()
        artifacts = {}
        facts = {}
        parser_meta: list[dict[str, str | None]] = []
        for evidence in self.store.project_evidence(project.project_id):
            if run.state == "CANCEL_REQUESTED":
                raise ServiceError("RUN_CANCELLED", "실행 취소가 요청되었습니다.", 409)
            data = self._read_verified_evidence(evidence)
            artifact = self._parse_evidence(
                data,
                evidence_version_id=evidence.evidence_version_id,
                file_name=evidence.file_name,
                object_id=evidence.object_id,
                expected_sha256=evidence.sha256,
            )
            self.metrics["parser_documents_total"] += 1
            self.metrics["parser_warnings_total"] += len(artifact.warnings)
            self.metrics["parser_divergence_total"] += sum(
                warning.code in {"PARSER_OUTPUT_DIVERGENCE", "SHADOW_PARSER_FAILED"}
                for warning in artifact.warnings
            )
            evidence.parse_state = artifact.state
            artifacts[evidence.evidence_version_id] = artifact
            parser_meta.append(
                {
                    "adapter_id": artifact.adapter_id,
                    "version": artifact.adapter_version,
                    "artifact_sha256": artifact.ir.parser.artifact_sha256 if artifact.ir else None,
                }
            )
            if artifact.ir:
                extracted = extract_facts(artifact.ir)
                try:
                    validate_schema(
                        "extracted-facts-v1.schema.json",
                        extracted.model_dump(mode="json"),
                    )
                except SchemaValidationError as exc:
                    raise ServiceError(
                        "FACT_SCHEMA_INVALID",
                        "추출 Fact가 버전별 JSON Schema를 통과하지 못했습니다.",
                        503,
                    ) from exc
                facts[evidence.evidence_version_id] = extracted
                self.store.facts[evidence.evidence_version_id] = facts[evidence.evidence_version_id]
            self.store.artifacts[evidence.evidence_version_id] = artifact
        context = RuleContext(
            run_id=run.run_id,
            assessment_period=project.assessment_period,
            evidence_versions=self.store.project_evidence(project.project_id),
            artifacts=artifacts,
            facts=facts,
        )
        loaded_packs = self._loaded_packs(project)
        selected_control_ids = set(run.selected_control_ids)
        assessments: list[ControlAssessment] = []
        findings = []
        links = []
        rule_results = []
        try:
            for framework_id, pack in loaded_packs:
                selected_controls = [
                    control
                    for control in pack.controls
                    if not selected_control_ids
                    or str(control.get("control_id", "")) in selected_control_ids
                ]
                control_rule_ids = {
                    str(control.get("control_id", "")): [
                        str(rule_id) for rule_id in control.get("rule_ids", [])
                    ]
                    for control in selected_controls
                }
                pack_rule_ids = list(
                    dict.fromkeys(
                        rule_id for rule_ids in control_rule_ids.values() for rule_id in rule_ids
                    )
                )
                if selected_control_ids and not pack_rule_ids:
                    continue
                pack_assessments, pack_findings, pack_links, pack_results = assess_rules(
                    context,
                    rule_ids=pack_rule_ids,
                    aggregation=pack.aggregation,
                    rule_definitions=pack.rules,
                    control_rule_ids=control_rule_ids,
                )
                for assessment in pack_assessments:
                    assessment.framework_id = framework_id
                assessments.extend(pack_assessments)
                findings.extend(pack_findings)
                links.extend(pack_links)
                rule_results.extend(pack_results)
        except (KeyError, ValueError) as exc:
            raise ServiceError(
                "CRITERIA_RULE_UNSUPPORTED", "기준팩의 규칙을 실행할 수 없습니다.", 503
            ) from exc
        common_pack = next(
            (
                pack
                for framework_id, pack in loaded_packs
                if framework_id == COMMON_QUALITY_FRAMEWORK_ID
            ),
            None,
        )
        quality_rule_ids = {
            str(rule.get("rule_id"))
            for rule in (common_pack.rules if common_pack else [])
            if rule.get("operator") == "quality_gate" and rule.get("rule_id")
        }
        quality_control_ids = {
            str(control.get("control_id"))
            for control in (common_pack.controls if common_pack else [])
            if any(str(rule_id) in quality_rule_ids for rule_id in control.get("rule_ids", []))
        }
        common_quality = next(
            (
                item
                for item in assessments
                if item.framework_id == COMMON_QUALITY_FRAMEWORK_ID
                and item.control_id in quality_control_ids
            ),
            None,
        )
        if run.parent_run_id:
            locked_links_by_control: dict[str, list[UUID]] = {}
            for parent_assessment in self.store.project_assessments(run.parent_run_id):
                locked_links_by_control[parent_assessment.control_id] = [
                    link_id
                    for link_id in parent_assessment.evidence_link_ids
                    if link_id in self.store.links and self.store.links[link_id].locked
                ]
            for assessment in assessments:
                for link_id in locked_links_by_control.get(assessment.control_id, []):
                    if link_id not in assessment.evidence_link_ids:
                        assessment.evidence_link_ids.append(link_id)
        if common_quality and common_quality.verdict != Verdict.COMPLIANT:
            quality_finding = next(
                (item for item in findings if item.finding_id in common_quality.finding_ids),
                None,
            )
            for assessment in assessments:
                if assessment.verdict != Verdict.COMPLIANT:
                    continue
                assessment.verdict = Verdict.UNDETERMINED
                assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
                assessment.decision_confidence = 0.0
                assessment.proposal_reason = (
                    "공통 파서·locator 품질 게이트가 통과되지 않아 준수 제안을 보류했습니다."
                )
                if quality_finding and quality_finding.finding_id not in assessment.finding_ids:
                    assessment.finding_ids.append(quality_finding.finding_id)
        self.metrics["manual_review_total"] += sum(
            item.review_state.value == "MANUAL_REVIEW_REQUIRED" for item in assessments
        )
        for item in assessments:
            self.store.assessments[item.assessment_id] = item
            run.assessment_ids.append(item.assessment_id)
        for item in findings:
            self.store.findings[item.finding_id] = item
        for item in links:
            self.store.links[item.link_id] = item
        run.rule_trace = rule_results
        finished = utcnow()
        schema_root = Path(os.getenv("KSECPROOF_SCHEMA_ROOT", str(Path.cwd() / "migrations")))
        manifest = ExecutionManifest(
            run_id=run.run_id,
            project_snapshot_hash=canonical_hash(
                {
                    "project": project.model_dump(mode="json"),
                    "evidence": [
                        item.model_dump(mode="json")
                        for item in self.store.project_evidence(project.project_id)
                    ],
                }
            ),
            evidence_versions=[
                {"id": str(item.evidence_version_id), "sha256": item.sha256}
                for item in self.store.project_evidence(project.project_id)
            ],
            criteria_packs=[
                {
                    "id": pack.pack_id,
                    "version": pack.version,
                    "sha256": criteria_pack_hash(pack),
                }
                for _framework_id, pack in loaded_packs
            ],
            frameworks=[
                item
                for item in self.framework_catalog()
                if item["framework_id"] in project.framework_ids
            ],
            application_hash=_file_set_hash(Path(__file__).resolve().parent, (".py",)),
            db_schema_version=getattr(self.store, "schema_version", "008"),
            db_schema_hash=_file_set_hash(schema_root, (".sql",)),
            parsers=parser_meta,
            fact_extractors=[
                {
                    "id": "deterministic-fact-extractor",
                    "version": "1.0.0",
                    "hash": canonical_hash(
                        {"id": "deterministic-fact-extractor", "version": "1.0.0"}
                    ),
                }
            ],
            rule_bundle_hash=canonical_hash(
                [
                    {"framework_id": framework_id, "rules": pack.rules}
                    for framework_id, pack in loaded_packs
                ]
            ),
            rule_trace_hash=canonical_hash([item.model_dump(mode="json") for item in rule_results]),
            started_at=run.created_at,
            finished_at=finished,
        )
        manifest.manifest_hash = canonical_hash(
            manifest.model_dump(mode="json", exclude={"manifest_hash", "signature"})
        )
        try:
            validate_schema("execution-manifest.schema.json", manifest.model_dump(mode="json"))
        except SchemaValidationError as exc:
            raise ServiceError(
                "EXECUTION_MANIFEST_INVALID",
                "실행 매니페스트가 버전별 JSON Schema를 통과하지 못했습니다.",
                503,
            ) from exc
        run.manifest = manifest
        run.finished_at = finished
        run.state = "SUCCEEDED"
        self.store.audit.append(
            "RUN_FINISHED",
            actor_id,
            {"run_id": str(run.run_id), "state": run.state},
            project.project_id,
        )
        if idem:
            self.store.idempotency[idem] = run
        self._flush()
        return run

    def add_review(
        self,
        assessment_id: UUID,
        reviewer_id: str,
        action: str,
        final_verdict: str,
        reason: str,
        *,
        role: str = "reviewer",
        final_applicability: str | None = None,
        reason_code: str = "OTHER",
    ) -> ReviewDecision:
        if assessment_id not in self.store.assessments:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        assessment = self.store.assessments[assessment_id]
        current_assessment = self.store.effective_assessment(assessment_id)
        run = self.store.runs.get(assessment.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        project = self.store.get_project(run.project_id)
        self.assert_access(run.project_id, reviewer_id, role=role)
        if action not in {"APPROVE", "OVERRIDE"}:
            raise ServiceError("INVALID_REVIEW_ACTION", "APPROVE 또는 OVERRIDE만 지원합니다.", 400)
        if action == "APPROVE" and final_verdict != assessment.verdict.value:
            raise ServiceError(
                "APPROVE_VERDICT_MISMATCH",
                (
                    "APPROVE는 시스템 제안 판정과 같은 값만 승인할 수 있습니다. "
                    "다른 판정은 OVERRIDE를 사용하세요."
                ),
                409,
            )
        related_links = [
            self.store.links[link_id]
            for link_id in assessment.evidence_link_ids
            if link_id in self.store.links and not self.store.links[link_id].excluded
        ]
        supporting_links = [link for link in related_links if link.relation == "SUPPORTS"]
        if final_verdict == "COMPLIANT" and (
            not supporting_links
            or any(not self._locator_replays(link) for link in supporting_links)
        ):
            raise ServiceError(
                "COMPLIANT_EVIDENCE_REQUIRED",
                "COMPLIANT 검토 결정에는 유효한 근거 위치가 필요합니다.",
                409,
            )
        if final_verdict == "NON_COMPLIANT" and not assessment.finding_ids:
            raise ServiceError(
                "NON_COMPLIANT_FINDING_REQUIRED",
                "NON_COMPLIANT 검토 결정에는 Finding이 필요합니다.",
                409,
            )
        if final_applicability not in {
            None,
            "APPLICABLE",
            "NOT_APPLICABLE",
            "OUT_OF_SCOPE",
            "UNDECIDED",
        }:
            raise ServiceError("INVALID_APPLICABILITY", "지원하지 않는 적용성 상태입니다.", 400)
        if final_applicability in {"NOT_APPLICABLE", "OUT_OF_SCOPE"} and not reason.strip():
            raise ServiceError(
                "APPLICABILITY_REASON_REQUIRED",
                "비적용 또는 범위 밖 판정에는 사유가 필요합니다.",
                409,
            )
        if final_applicability == "NOT_APPLICABLE" and (
            not related_links or any(not self._locator_replays(link) for link in related_links)
        ):
            raise ServiceError(
                "APPLICABILITY_EVIDENCE_REQUIRED",
                "비적용 판정에는 근거 EvidenceLink가 필요합니다.",
                409,
            )
        if final_applicability == "OUT_OF_SCOPE" and not project.scope_statement.strip():
            raise ServiceError(
                "APPLICABILITY_SCOPE_REQUIRED", "범위 밖 판정을 확인할 수 없습니다.", 409
            )
        if not reason_code.strip() or len(reason_code) > 100:
            raise ServiceError("REVIEW_REASON_CODE_REQUIRED", "검토 사유 코드가 필요합니다.", 400)
        decision = ReviewDecision(
            assessment_id=assessment_id,
            reviewer_id=reviewer_id,
            action=action,
            final_verdict=final_verdict,
            reason=reason,
            reason_code=reason_code,
            final_applicability=final_applicability,  # type: ignore[arg-type]
        )  # type: ignore[arg-type]
        self.store.reviews[decision.decision_id] = decision
        self.store.audit.append(
            "REVIEW_DECISION_ADDED",
            reviewer_id,
            {
                "assessment_id": str(assessment_id),
                "decision_id": str(decision.decision_id),
                "action": action,
                "before_verdict": current_assessment.verdict.value,
                "before_applicability": current_assessment.applicability.value,
                "final_verdict": final_verdict,
                "final_applicability": final_applicability,
                "reason_code": reason_code,
                "reason_sha256": sha256_bytes(reason.encode("utf-8")),
            },
            project.project_id,
        )
        self._flush()
        return decision

    def _locator_replays(self, link: EvidenceLink) -> bool:
        artifact = self.store.artifacts.get(link.evidence_version_id)
        if not artifact or not artifact.ir:
            return False
        return any(block.locator == link.locator for block in artifact.ir.blocks)

    def _source_block_for_link(self, evidence_version_id: UUID, locator: Any) -> Any:
        artifact = self.store.artifacts.get(evidence_version_id)
        if not artifact or not artifact.ir:
            raise ServiceError(
                "INVALID_LOCATOR", "근거 위치를 원본 IR에서 재생할 수 없습니다.", 409
            )
        block = next((item for item in artifact.ir.blocks if item.locator == locator), None)
        if block is None:
            raise ServiceError(
                "INVALID_LOCATOR", "근거 위치를 원본 IR에서 재생할 수 없습니다.", 409
            )
        return block

    @staticmethod
    def _quote_matches_source(source_text: str, quote: str) -> bool:
        if quote in source_text:
            return True
        return " ".join(quote.split()) in " ".join(source_text.split())

    def _assert_release_criteria_pack_bindings(self) -> None:
        """Bind readiness's approved pack files to the packs loaded for execution."""
        blocked: dict[str, str] = {}
        for definition in framework_catalog():
            framework_id = definition["framework_id"]
            runtime_pack = self.framework_packs.get(framework_id)
            configured_path = os.getenv(definition["criteria_pack_env"])
            if runtime_pack is None or not configured_path:
                blocked[framework_id] = "NOT_CONFIGURED"
                continue
            try:
                configured_pack = load_criteria_pack(configured_path, development=False)
            except Exception:
                blocked[framework_id] = "CONFIGURATION_ERROR"
                continue
            if (
                configured_pack.pack_id != runtime_pack.pack_id
                or configured_pack.version != runtime_pack.version
                or criteria_pack_hash(configured_pack) != criteria_pack_hash(runtime_pack)
            ):
                blocked[framework_id] = "RUNTIME_PACK_MISMATCH"
        if blocked:
            raise ServiceError(
                "RELEASE_CRITERIA_PACK_MISMATCH",
                "출시 readiness가 검증한 기준팩과 실행 기준팩이 일치하지 않습니다.",
                503,
                details={"frameworks": blocked},
            )

    def report_stage(self) -> str:
        """Return the configured report stage only after its release gate passes."""
        stage = os.getenv("KSECPROOF_REPORT_STAGE", "TECHNICAL_ALPHA").strip().upper()
        if stage == "TECHNICAL_ALPHA":
            return stage
        if stage not in {"RULES_MVP", "PILOT"}:
            raise ServiceError("INVALID_REPORT_STAGE", "지원하지 않는 보고서 단계입니다.", 503)

        evidence_path = os.getenv("KSECPROOF_RELEASE_EVIDENCE_PATH")
        metrics_path = os.getenv("KSECPROOF_RELEASE_METRICS_PATH")
        evidence_root = os.getenv("KSECPROOF_RELEASE_EVIDENCE_ROOT")
        if not evidence_path or not metrics_path or not evidence_root:
            raise ServiceError(
                "RELEASE_GATE_REQUIRED",
                "Rules MVP/Pilot 보고서에는 서명된 출시 증적과 readiness PASS가 필요합니다.",
                503,
            )
        try:
            evidence = load_json(evidence_path)
            metrics = load_json(metrics_path)
            result = check_readiness(
                evidence=evidence,
                metrics=metrics,
                stage="rules-mvp" if stage == "RULES_MVP" else "pilot",
                evidence_root=evidence_root,
                pack_paths=[
                    os.getenv("KSECPROOF_NIS_2026_CRITERIA_PACK", "__missing_nis_pack__"),
                    os.getenv("KSECPROOF_ISMS_P_CRITERIA_PACK", "__missing_isms_p_pack__"),
                ],
                require_artifacts=True,
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise ServiceError(
                "RELEASE_GATE_INVALID",
                "출시 readiness 증적을 검증할 수 없습니다.",
                503,
            ) from exc
        if result.get("status") != PASS:
            raise ServiceError(
                "RELEASE_GATE_NOT_PASSED",
                "Rules MVP/Pilot 출시 게이트가 통과되지 않았습니다.",
                503,
            )
        self._assert_release_criteria_pack_bindings()
        return stage

    def create_report(
        self,
        project_id: UUID,
        run_id: UUID,
        actor_id: str,
        *,
        role: str = "operator",
        report_state: str = "DRAFT",
    ) -> object:
        project = self.assert_access(project_id, actor_id, role=role)
        run = self.store.runs.get(run_id)
        if not run or run.project_id != project.project_id or not run.manifest:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        if report_state not in {"DRAFT", "FINAL_INTERNAL"}:
            raise ServiceError("INVALID_REPORT_STATE", "지원하지 않는 보고서 상태입니다.", 400)
        assessments = [
            self.store.effective_assessment(item.assessment_id)
            if item.assessment_id in self.store.assessments
            else item
            for item in self.store.project_assessments(run.run_id)
        ]
        if report_state == "FINAL_INTERNAL":
            if role not in {"reviewer", "admin"}:
                raise ServiceError(
                    "FORBIDDEN",
                    "내부 최종 보고서는 검토자 또는 관리자만 생성할 수 있습니다.",
                    403,
                )
            pending = [
                item
                for item in assessments
                if str(getattr(item.review_state, "value", item.review_state))
                not in {"REVIEW_APPROVED", "REVIEW_OVERRIDDEN"}
            ]
            if pending:
                raise ServiceError(
                    "REVIEW_REQUIRED",
                    f"{len(pending)}개 통제가 아직 검토되지 않았습니다.",
                    409,
                )
        findings = [
            item
            for item in self.store.findings.values()
            if any(item.finding_id in assessment.finding_ids for assessment in assessments)
        ]
        try:
            for assessment in assessments:
                related_links = [
                    self.store.links[link_id]
                    for link_id in assessment.evidence_link_ids
                    if link_id in self.store.links and not self.store.links[link_id].excluded
                ]
                supporting_links = [
                    link for link in related_links if link.relation == "SUPPORTS"
                ]
                if assessment.verdict == Verdict.COMPLIANT and (
                    not supporting_links
                    or any(not self._locator_replays(link) for link in supporting_links)
                ):
                    raise ServiceError(
                        "COMPLIANT_EVIDENCE_REQUIRED",
                        "COMPLIANT 보고서에는 원본 IR로 재생 가능한 근거 위치가 필요합니다.",
                        409,
                    )
                if assessment.applicability.value == "UNDECIDED":
                    raise ServiceError(
                        "APPLICABILITY_REVIEW_REQUIRED",
                        "적용성이 확정되지 않은 통제는 보고서에 포함할 수 없습니다.",
                        409,
                    )
                if assessment.applicability.value == "NOT_APPLICABLE":
                    decision = self.store.reviews.get(assessment.review_decision_id)
                    if not decision or not decision.reason.strip() or not related_links:
                        raise ServiceError(
                            "APPLICABILITY_EVIDENCE_REQUIRED",
                            "비적용 통제에는 승인·사유·근거가 필요합니다.",
                            409,
                        )
                assessment.assert_invariants(
                    findings,
                    related_links,
                )
        except ValueError as exc:
            raise ServiceError(
                "ASSESSMENT_INVARIANT_FAILED", "보고서에 포함할 판정 불변식이 깨졌습니다.", 409
            ) from exc
        report_stage = self.report_stage()
        if report_stage in {"RULES_MVP", "PILOT"} and report_state == "FINAL_INTERNAL":
            if not project.reviewer_user_ids:
                raise ServiceError(
                    "PROJECT_REVIEWER_REQUIRED",
                    "Rules MVP/Pilot 최종 보고서에는 검토자가 필요합니다.",
                    409,
                )
            if not project.retention_policy_id:
                raise ServiceError(
                    "PROJECT_RETENTION_POLICY_REQUIRED",
                    "Rules MVP/Pilot 최종 보고서에는 보존정책이 필요합니다.",
                    409,
                )
        revision = (
            max(
                (
                    item.revision
                    for item in self.store.reports.values()
                    if item.project_id == project.project_id
                ),
                default=0,
            )
            + 1
        )
        report = build_report(
            project,
            run,
            assessments,
            findings,
            run.manifest.model_dump(mode="json"),
            self.signer,
            revision,
            report_state=report_state,
            stage=report_stage,
            links=[
                self.store.links[link_id]
                for assessment in assessments
                for link_id in assessment.evidence_link_ids
                if link_id in self.store.links and not self.store.links[link_id].excluded
            ],
        )
        report.artifact_object_ids = {
            "json": self.store.objects.put(canonical_bytes(report.json_content)),
            "html": self.store.objects.put(report.html_content.encode("utf-8")),
            "pdf": self.store.objects.put(report.pdf_content),
        }
        self.store.reports[report.report_id] = report
        self.store.audit.append(
            "REPORT_SNAPSHOT_CREATED",
            actor_id,
            {"report_id": str(report.report_id), "snapshot_hash": report.snapshot_hash},
            project.project_id,
        )
        self.metrics["reports_total"] += 1
        self._flush()
        return report
