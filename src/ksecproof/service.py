"""Application service for the first end-to-end vertical slice."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

from .canonical import canonical_hash, sha256_bytes
from .criteria import criteria_pack_hash, load_criteria_pack
from .domain import (
    AssessmentRun,
    EvidenceVersion,
    ExecutionManifest,
    IRWarning,
    ParseArtifact,
    ParseState,
    Project,
    ReviewDecision,
    WarningSeverity,
    utcnow,
)
from .facts import extract_facts
from .parsers import ParserRegistry, canonical_ir_hash
from .reporting import Signer, build_report
from .rules import RuleContext, assess_rules
from .safety import detect_bytes
from .storage import MemoryStore


class ServiceError(ValueError):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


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
        self.parsers = ParserRegistry()
        production_store = os.getenv("KSECPROOF_ENV", "development") == "production" and getattr(
            self.store, "queue_runs", False
        )
        if production_store and os.getenv("KSECPROOF_PARSER_MODE", "isolated") != "isolated":
            raise ServiceError(
                "PARSER_ISOLATION_REQUIRED",
                "production에서는 격리 parser worker가 필요합니다.",
                503,
            )
        self.criteria_pack = load_criteria_pack(development=not production_store)
        self.signer = Signer()
        self.metrics: dict[str, int] = {
            "runs_total": 0,
            "parser_documents_total": 0,
            "parser_warnings_total": 0,
            "parser_divergence_total": 0,
            "manual_review_total": 0,
        }

    def _flush(self) -> None:
        try:
            self.store.flush()
        except Exception as exc:
            raise ServiceError("PERSISTENCE_FAILED", "상태 저장에 실패했습니다.", 503) from exc

    def create_project(self, project: Project, actor_id: str) -> Project:
        project.owner_user_id = actor_id
        self.store.add_project(project)
        self.store.audit.append(
            "PROJECT_CREATED", actor_id, {"project_id": str(project.project_id)}, project.project_id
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
        if actor_id != project.owner_user_id and not is_admin:
            raise ServiceError(
                "FORBIDDEN", "프로젝트 소유자 또는 관리자만 ACL을 변경할 수 있습니다.", 403
            )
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
        from .safety import MAX_FILE_BYTES, antivirus_scan

        if len(data) > MAX_FILE_BYTES:
            raise ServiceError("LIMIT_EXCEEDED", "파일 크기 한도를 초과했습니다.", 413)
        try:
            detect_bytes(data)
        except Exception as exc:
            code = getattr(exc, "code", "UNSUPPORTED_FORMAT")
            raise ServiceError(code, "지원되지 않거나 안전하지 않은 파일입니다.", 400) from exc
        try:
            scan_status = antivirus_scan(data)
        except Exception as exc:
            code = getattr(exc, "code", "AV_SCAN_FAILED")
            raise ServiceError(
                code, "안티바이러스 검사에 실패하여 반입을 중단했습니다.", 400
            ) from exc
        sha256 = sha256_bytes(data)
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
        safe_name = file_name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if not safe_name or len(safe_name) > 255:
            raise ServiceError("INVALID_FILE_NAME", "파일명이 올바르지 않습니다.", 400)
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
        self._flush()
        return version

    def run_project(
        self,
        project_id: UUID,
        actor_id: str,
        idempotency_key: str | None = None,
        *,
        role: str = "operator",
    ) -> AssessmentRun:
        project = self.assert_access(project_id, actor_id, role=role)
        idem = f"run:{project_id}:{actor_id}:{idempotency_key}" if idempotency_key else None
        if idem and idem in self.store.idempotency:
            return self.store.idempotency[idem]
        if getattr(self.store, "queue_runs", False):
            run = AssessmentRun(
                project_id=project.project_id, idempotency_key=idempotency_key, state="PENDING"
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
            project_id=project.project_id, idempotency_key=idempotency_key, state="RUNNING"
        )
        self.store.add_run(run)
        return self._execute_run(run, actor_id, idem)

    def execute_run(self, run_id: UUID, actor_id: str, *, role: str = "operator") -> AssessmentRun:
        run = self.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        self.assert_access(run.project_id, actor_id, role=role)
        return self._execute_run(run, actor_id, None)

    def _execute_run(self, run: AssessmentRun, actor_id: str, idem: str | None) -> AssessmentRun:
        try:
            return self._execute_run_body(run, actor_id, idem)
        except ServiceError:
            self._mark_run_failed(run, actor_id, "RUN_FAILED")
            raise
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
        self, data: bytes, evidence_version_id: UUID, file_name: str
    ) -> ParseArtifact:
        if os.getenv("KSECPROOF_PARSER_MODE", "inprocess") != "isolated":
            artifact = self.parsers.parse(
                data, evidence_version_id=evidence_version_id, file_name=file_name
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
        if any(
            not block.provenance.parser_id
            or not block.provenance.extraction_path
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
            data = self.store.objects.read(evidence.object_id)
            artifact = self._parse_evidence(
                data, evidence_version_id=evidence.evidence_version_id, file_name=evidence.file_name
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
                    "artifact_sha256": artifact.ir.parser.artifact_sha256
                    if artifact.ir
                    else None,
                }
            )
            if artifact.ir:
                facts[evidence.evidence_version_id] = extract_facts(artifact.ir)
                self.store.facts[evidence.evidence_version_id] = facts[evidence.evidence_version_id]
            self.store.artifacts[evidence.evidence_version_id] = artifact
        context = RuleContext(
            run_id=run.run_id,
            assessment_period=project.assessment_period,
            evidence_versions=self.store.project_evidence(project.project_id),
            artifacts=artifacts,
            facts=facts,
        )
        try:
            pack_rule_ids = list(
                dict.fromkeys(
                    str(rule_id)
                    for control in self.criteria_pack.controls
                    for rule_id in control.get("rule_ids", [])
                )
            )
            assessments, findings, links, _results = assess_rules(
                context, rule_ids=pack_rule_ids, aggregation=self.criteria_pack.aggregation
            )
        except (KeyError, ValueError) as exc:
            raise ServiceError(
                "CRITERIA_RULE_UNSUPPORTED", "기준팩의 규칙을 실행할 수 없습니다.", 503
            ) from exc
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
        finished = utcnow()
        schema_root = Path(
            os.getenv("KSECPROOF_SCHEMA_ROOT", str(Path.cwd() / "migrations"))
        )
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
                    "id": self.criteria_pack.pack_id,
                    "version": self.criteria_pack.version,
                    "sha256": criteria_pack_hash(self.criteria_pack),
                }
            ],
            application_hash=_file_set_hash(Path(__file__).resolve().parent, (".py",)),
            db_schema_version=getattr(self.store, "schema_version", "003"),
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
            rule_bundle_hash=canonical_hash(self.criteria_pack.rules),
            started_at=run.created_at,
            finished_at=finished,
        )
        manifest.manifest_hash = canonical_hash(
            manifest.model_dump(mode="json", exclude={"manifest_hash", "signature"})
        )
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
    ) -> ReviewDecision:
        if assessment_id not in self.store.assessments:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        assessment = self.store.assessments[assessment_id]
        run = self.store.runs.get(assessment.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        self.assert_access(run.project_id, reviewer_id, role=role)
        if action not in {"APPROVE", "OVERRIDE"}:
            raise ServiceError("INVALID_REVIEW_ACTION", "APPROVE 또는 OVERRIDE만 지원합니다.", 400)
        related_links = [
            self.store.links[link_id]
            for link_id in assessment.evidence_link_ids
            if link_id in self.store.links
        ]
        if final_verdict == "COMPLIANT" and (
            not related_links or any(not link.locator.points_to_source() for link in related_links)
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
        decision = ReviewDecision(
            assessment_id=assessment_id,
            reviewer_id=reviewer_id,
            action=action,
            final_verdict=final_verdict,
            reason=reason,
        )  # type: ignore[arg-type]
        self.store.reviews[decision.decision_id] = decision
        self.store.audit.append(
            "REVIEW_DECISION_ADDED",
            reviewer_id,
            {
                "assessment_id": str(assessment_id),
                "decision_id": str(decision.decision_id),
                "action": action,
            },
            None,
        )
        self._flush()
        return decision

    def create_report(
        self, project_id: UUID, run_id: UUID, actor_id: str, *, role: str = "reviewer"
    ) -> object:
        project = self.assert_access(project_id, actor_id, role=role)
        run = self.store.runs.get(run_id)
        if not run or run.project_id != project.project_id or not run.manifest:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        assessments = [
            self.store.effective_assessment(item.assessment_id)
            if item.assessment_id in self.store.assessments
            else item
            for item in self.store.project_assessments(run.run_id)
        ]
        findings = [
            item
            for item in self.store.findings.values()
            if any(item.finding_id in assessment.finding_ids for assessment in assessments)
        ]
        try:
            for assessment in assessments:
                assessment.assert_invariants(
                    findings,
                    [
                        self.store.links[link_id]
                        for link_id in assessment.evidence_link_ids
                        if link_id in self.store.links
                    ],
                )
        except ValueError as exc:
            raise ServiceError(
                "ASSESSMENT_INVARIANT_FAILED", "보고서에 포함할 판정 불변식이 깨졌습니다.", 409
            ) from exc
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
            links=[
                self.store.links[link_id]
                for assessment in assessments
                for link_id in assessment.evidence_link_ids
                if link_id in self.store.links
            ],
        )
        self.store.reports[report.report_id] = report
        self.store.audit.append(
            "REPORT_SNAPSHOT_CREATED",
            actor_id,
            {"report_id": str(report.report_id), "snapshot_hash": report.snapshot_hash},
            project.project_id,
        )
        self._flush()
        return report
