"""Minimal object and metadata stores.

The in-memory store is deliberately for Technical Alpha/local tests. SQLite
is the single-node Windows Technical Alpha store; the SQL DDL in migrations/
remains the PostgreSQL multi-process persistence contract.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from .audit import AuditLog
from .crypto import decrypt_object, encrypt_object, object_key
from .domain import (
    AssessmentRun,
    ControlAssessment,
    DestructionRequest,
    EvidenceLink,
    EvidenceVersion,
    Finding,
    ParseArtifact,
    Project,
    RemediationRequest,
    ReportSnapshot,
    RetentionPolicy,
    ReviewDecision,
    ReviewState,
    UploadSession,
    UserAccount,
)


class ObjectStore:
    def __init__(self, root: str | Path | None = None, *, require_encryption: bool = False) -> None:
        self.root = Path(root or os.getenv("KSECPROOF_OBJECT_ROOT", "var/objects"))
        self.key = object_key()
        self.require_encryption = require_encryption
        if require_encryption and self.key is None:
            raise ValueError("KSECPROOF_OBJECT_KEY_B64 is required for persistent object storage")
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass

    def put(self, data: bytes) -> UUID:
        object_id = uuid4()
        target = self.root / str(object_id)
        fd, temporary = tempfile.mkstemp(prefix="upload-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypt_object(data, self.key))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except Exception:
            Path(temporary).unlink(missing_ok=True)
            raise
        return object_id

    def read(self, object_id: UUID) -> bytes:
        target = self.root / str(object_id)
        if target.is_symlink() or not target.is_file():
            raise FileNotFoundError("object not found")
        return decrypt_object(target.read_bytes(), self.key, required=self.require_encryption)

    def delete(self, object_id: UUID) -> None:
        target = self.root / str(object_id)
        if target.is_symlink() or not target.is_file():
            raise FileNotFoundError("object not found")
        target.unlink()


class MemoryStore:
    def __init__(
        self, object_root: str | Path | None = None, *, require_encryption: bool = False
    ) -> None:
        self.objects = ObjectStore(object_root, require_encryption=require_encryption)
        self.projects: dict[UUID, Project] = {}
        self.project_acl: dict[UUID, dict[str, str]] = {}
        self.evidence: dict[UUID, EvidenceVersion] = {}
        self.evidence_by_project: dict[UUID, list[UUID]] = {}
        self.upload_sessions: dict[UUID, UploadSession] = {}
        self.upload_root = Path(
            os.getenv("KSECPROOF_UPLOAD_ROOT", str(self.objects.root.parent / "uploads"))
        )
        self.upload_root.mkdir(parents=True, exist_ok=True)
        try:
            self.upload_root.chmod(0o700)
        except OSError:
            pass
        self.artifacts: dict[UUID, ParseArtifact] = {}
        self.facts: dict[UUID, Any] = {}
        self.runs: dict[UUID, AssessmentRun] = {}
        self.assessments: dict[UUID, ControlAssessment] = {}
        self.findings: dict[UUID, Finding] = {}
        self.links: dict[UUID, EvidenceLink] = {}
        self.reviews: dict[UUID, ReviewDecision] = {}
        self.remediations: dict[UUID, RemediationRequest] = {}
        self.reports: dict[UUID, ReportSnapshot] = {}
        self.users: dict[str, UserAccount] = {}
        self.retention_policies: dict[str, RetentionPolicy] = {}
        self.destruction_requests: dict[UUID, DestructionRequest] = {}
        # Criteria manifests are immutable by pack_id@version.  Governance
        # actions only change per-pack activation state; they never rewrite a
        # signed manifest.  The singular field remains for old snapshots.
        self.criteria_packs: dict[str, dict[str, Any]] = {}
        self.criteria_pack_active: str | None = None
        self.criteria_pack_active_keys: set[str] = set()
        self.criteria_pack_lifecycle: dict[str, str] = {}
        self.idempotency: dict[str, Any] = {}
        self.audit = AuditLog(
            require_configured=(
                require_encryption and os.getenv("KSECPROOF_ENV", "development") == "production"
            )
        )

    def flush(self) -> None:
        """Persist a mutation when a durable store supplies that boundary."""
        return None

    def get_project(self, project_id: UUID) -> Project:
        try:
            return self.projects[project_id]
        except KeyError as exc:
            raise KeyError("project not found") from exc

    def list_projects(self) -> list[Project]:
        return sorted(self.projects.values(), key=lambda item: item.created_at, reverse=True)

    def add_project(self, project: Project) -> None:
        self.projects[project.project_id] = project
        self.project_acl[project.project_id] = {project.owner_user_id: "owner"}
        self.evidence_by_project.setdefault(project.project_id, [])

    def add_evidence(self, evidence: EvidenceVersion) -> None:
        self.evidence[evidence.evidence_version_id] = evidence
        self.evidence_by_project.setdefault(evidence.project_id, []).append(
            evidence.evidence_version_id
        )

    def project_evidence(self, project_id: UUID) -> list[EvidenceVersion]:
        return [self.evidence[item] for item in self.evidence_by_project.get(project_id, [])]

    def add_run(self, run: AssessmentRun) -> None:
        self.runs[run.run_id] = run

    def project_assessments(self, run_id: UUID) -> list[ControlAssessment]:
        return [item for item in self.assessments.values() if item.run_id == run_id]

    def effective_assessment(self, assessment_id: UUID) -> ControlAssessment:
        assessment = self.assessments[assessment_id]
        review = max(
            (item for item in self.reviews.values() if item.assessment_id == assessment_id),
            key=lambda item: item.created_at,
            default=None,
        )
        if not review:
            return assessment
        return assessment.model_copy(
            update={
                "verdict": review.final_verdict,
                "applicability": review.final_applicability or assessment.applicability,
                "reason_code": review.reason_code,
                "review_state": ReviewState.REVIEW_APPROVED
                if review.action == "APPROVE"
                else ReviewState.REVIEW_OVERRIDDEN,
                "review_decision_id": review.decision_id,
            }
        )
