"""PostgreSQL-backed runtime store and polling job queue.

The normalized SQL tables remain the long-term reporting contract.  Runtime
objects are also stored as validated JSON snapshots so the first production
vertical slice can restore the exact Pydantic domain state without a lossy
object-to-relational mapper.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4, uuid5

try:  # Optional for Technical Alpha and documentation builds.
    import psycopg
except ImportError:  # pragma: no cover - exercised by environments without psycopg.
    psycopg = None  # type: ignore[assignment]

from .audit import AuditEvent
from .canonical import canonical_hash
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
    UploadSession,
    UserAccount,
)
from .facts import DocumentFacts
from .storage import MemoryStore

ConnectionFactory = Callable[[str], Any]
_BYTES_KEY = "__ksecproof_bytes_b64__"
_PROJECTION_NAMESPACE = UUID("d9c5bc4f-2d1e-4d1f-8f7c-0f0c0d7b8a19")


@dataclass(frozen=True)
class IdempotencyRecord:
    namespace: str
    key: str
    value: Any
    created: bool


@dataclass(frozen=True)
class Job:
    job_id: UUID
    kind: str
    payload: Any
    attempts: int
    status: str
    worker_id: str | None = None


def _json_safe(value: Any) -> Any:
    """Convert domain values to strict JSON without corrupting binary reports."""
    if isinstance(value, bytes):
        return {_BYTES_KEY: base64.b64encode(value).decode("ascii")}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (UUID, datetime, date, StrEnum)):
        return value.value if isinstance(value, StrEnum) else str(value)
    if hasattr(value, "model_dump"):
        return _json_safe(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    raise TypeError(f"unsupported JSON value: {type(value).__name__}")


def _json_restore(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {_BYTES_KEY}:
            return base64.b64decode(value[_BYTES_KEY], validate=True)
        return {key: _json_restore(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_restore(item) for item in value]
    return value


def _restore_payload(value: Any) -> Any:
    return _json_restore(value if not isinstance(value, str) else json.loads(value))


def _encoded(value: Any) -> str:
    return json.dumps(_json_safe(value), separators=(",", ":"), ensure_ascii=False)


def _projection_uuid(kind: str, external_id: str) -> UUID:
    """Keep string-domain identities stable in the UUID normalized contract."""
    try:
        return UUID(str(external_id))
    except (AttributeError, TypeError, ValueError):
        return uuid5(_PROJECTION_NAMESPACE, f"{kind}:{external_id}")


class PostgresStore(MemoryStore):
    """Durable store with an atomic PostgreSQL polling queue."""

    schema_version = "010"

    def __init__(
        self,
        dsn: str | None = None,
        *,
        connect: ConnectionFactory | None = None,
        object_root: str | os.PathLike[str] | None = None,
        load: bool = False,
        require_encryption: bool = False,
    ) -> None:
        super().__init__(object_root, require_encryption=require_encryption)
        self.dsn = dsn or os.getenv("DATABASE_URL")
        self._connect = connect
        self.queue_runs = True
        if load and self.dsn:
            self.load_state()

    @classmethod
    def from_env(cls) -> PostgresStore:
        dsn = os.getenv("DATABASE_URL")
        if not dsn:
            raise RuntimeError("DATABASE_URL is required for production persistence")
        return cls(
            dsn,
            object_root=os.getenv("KSECPROOF_OBJECT_ROOT", "var/objects"),
            load=True,
            require_encryption=True,
        )

    def _open(self) -> Any:
        if not self.dsn:
            raise RuntimeError("DATABASE_URL is required for PostgreSQL persistence")
        if self._connect:
            return self._connect(self.dsn)
        if psycopg is None:
            raise RuntimeError("psycopg is required for PostgreSQL persistence")
        return psycopg.connect(self.dsn)

    @contextmanager
    def _transaction(self) -> Iterator[Any]:
        connection = self._open()
        try:
            with connection.transaction():
                yield connection
        finally:
            connection.close()

    def health_check(self) -> bool:
        try:
            with self._transaction() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1")
                    return cursor.fetchone() == (1,)
        except Exception:
            return False

    def claim_idempotency(self, namespace: str, key: str, value: Any) -> IdempotencyRecord:
        if not namespace or not key:
            raise ValueError("namespace and key are required")
        encoded = _encoded(value)
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO idempotency_records (namespace, idempotency_key, value)
                    VALUES (%s, %s, %s::jsonb)
                    ON CONFLICT (namespace, idempotency_key) DO NOTHING
                    RETURNING value
                    """,
                    (namespace, key, encoded),
                )
                inserted = cursor.fetchone()
                if inserted is not None:
                    return IdempotencyRecord(namespace, key, value, True)
                cursor.execute(
                    """
                    SELECT value
                    FROM idempotency_records
                    WHERE namespace = %s AND idempotency_key = %s
                    """,
                    (namespace, key),
                )
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("idempotency record disappeared")
                stored = row[0] if not isinstance(row[0], str) else json.loads(row[0])
                return IdempotencyRecord(namespace, key, _json_restore(stored), False)

    def enqueue_job(
        self,
        kind: str,
        payload: Any,
        *,
        idempotency_key: str | None = None,
        available_at: datetime | None = None,
    ) -> UUID:
        if not kind:
            raise ValueError("kind is required")
        job_id = uuid4()
        encoded = _encoded(payload)
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                return self._insert_job_cursor(
                    cursor, job_id, kind, encoded, idempotency_key, available_at
                )

    @staticmethod
    def _insert_job_cursor(
        cursor: Any,
        job_id: UUID,
        kind: str,
        encoded: str,
        idempotency_key: str | None,
        available_at: datetime | None,
    ) -> UUID:
        cursor.execute(
            """
            INSERT INTO jobs (job_id, kind, payload, idempotency_key, available_at)
            VALUES (%s, %s, %s::jsonb, %s, COALESCE(%s, now()))
            ON CONFLICT (idempotency_key)
            DO UPDATE SET job_id = jobs.job_id
            RETURNING job_id
            """,
            (job_id, kind, encoded, idempotency_key, available_at),
        )
        row = cursor.fetchone()
        if row is None:
            raise RuntimeError("job insert did not return a job id")
        return UUID(str(row[0]))

    def claim_job(self, worker_id: str, *, lease_seconds: int = 300) -> Job | None:
        if not worker_id:
            raise ValueError("worker_id is required")
        if lease_seconds < 1:
            raise ValueError("lease_seconds must be positive")
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    WITH candidate AS (
                      SELECT job_id
                      FROM jobs
                      WHERE available_at <= now()
                        AND (status IN ('PENDING', 'RETRY_WAIT')
                             OR (status = 'RUNNING'
                                 AND locked_at < now() - (%s * interval '1 second')))
                      ORDER BY available_at, created_at
                      FOR UPDATE SKIP LOCKED
                      LIMIT 1
                    )
                    UPDATE jobs AS job
                    SET status = 'RUNNING', locked_by = %s, locked_at = now(),
                        attempts = job.attempts + 1
                    FROM candidate
                    WHERE job.job_id = candidate.job_id
                    RETURNING job.job_id, job.kind, job.payload, job.attempts,
                              job.status, job.locked_by
                    """,
                    (lease_seconds, worker_id),
                )
                row = cursor.fetchone()
                if row is None:
                    return None
                payload = row[2] if not isinstance(row[2], str) else json.loads(row[2])
                return Job(
                    UUID(str(row[0])), row[1], _json_restore(payload), row[3], row[4], row[5]
                )

    def finish_job(
        self, job_id: UUID, worker_id: str, *, success: bool, error: str | None = None
    ) -> bool:
        # The first worker is intentionally fail-closed; retry policy is added
        # only when a measured transient failure class exists.
        status = "SUCCEEDED" if success else "FAILED_PERMANENT"
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE jobs
                    SET status = %s, locked_by = NULL, locked_at = NULL,
                        last_error = %s, finished_at = CASE WHEN %s THEN now() ELSE NULL END
                    WHERE job_id = %s AND status = 'RUNNING' AND locked_by = %s
                    """,
                    (status, error, success, job_id, worker_id),
                )
                return cursor.rowcount == 1

    def enqueue_run(self, run_id: UUID, actor_id: str, role: str = "operator") -> UUID:
        return self.enqueue_job(
            "assessment_run",
            {"run_id": str(run_id), "actor_id": actor_id, "role": role},
            idempotency_key=f"run:{run_id}",
        )

    def queue_run(self, run_id: UUID, actor_id: str, role: str = "operator") -> UUID:
        """Persist the run snapshot and queue row in the same transaction."""
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                self._flush_cursor(cursor)
                return self._insert_job_cursor(
                    cursor,
                    uuid4(),
                    "assessment_run",
                    _encoded({"run_id": str(run_id), "actor_id": actor_id, "role": role}),
                    f"run:{run_id}",
                    None,
                )

    def claim_run_job(self, worker_id: str) -> Job | None:
        return self.claim_job(worker_id)

    def finish_run_job(
        self, job: Job, worker_id: str, *, success: bool, error: str | None = None
    ) -> bool:
        return self.finish_job(job.job_id, worker_id, success=success, error=error)

    def _upsert_object(self, cursor: Any, kind: str, object_id: UUID, value: Any) -> None:
        cursor.execute(
            """
            INSERT INTO runtime_objects (kind, object_id, payload)
            VALUES (%s, %s, %s::jsonb)
            ON CONFLICT (kind, object_id)
            DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()
            """,
            (kind, object_id, _encoded(value)),
        )

    def _flush_normalized_cursor(self, cursor: Any) -> None:
        """Project validated runtime state into the PostgreSQL reporting contract."""
        organizations = {project.organization_id for project in self.projects.values()}
        user_roles: dict[str, set[str]] = {}
        user_created: dict[str, datetime] = {}

        def remember_user(
            user_id: str, role: str = "operator", created_at: datetime | None = None
        ) -> None:
            if not user_id:
                return
            user_roles.setdefault(user_id, set()).add(role)
            if created_at is not None:
                user_created[user_id] = min(
                    created_at, user_created.get(user_id, created_at)
                )

        for user_id, user in self.users.items():
            for role in user.roles:
                remember_user(user_id, role, user.created_at)
        for project_id, members in self.project_acl.items():
            project = self.projects.get(project_id)
            if project:
                remember_user(project.owner_user_id, "owner", project.created_at)
                for reviewer_id in project.reviewer_user_ids:
                    remember_user(reviewer_id, "reviewer", project.created_at)
            for user_id, role in members.items():
                remember_user(user_id, role, project.created_at if project else None)
        for project in self.projects.values():
            remember_user(project.owner_user_id, "owner", project.created_at)
            for reviewer_id in project.reviewer_user_ids:
                remember_user(reviewer_id, "reviewer", project.created_at)
        for review in self.reviews.values():
            remember_user(review.reviewer_id)
        for remediation in self.remediations.values():
            remember_user(remediation.assignee_id)
            remember_user(remediation.created_by)
        for request in self.destruction_requests.values():
            remember_user(request.requested_by)
            for user_id in request.approved_by:
                remember_user(user_id)
        for event in self.audit.events:
            remember_user(event.actor_id)

        for organization_id in organizations:
            projected_id = _projection_uuid("organization", organization_id)
            cursor.execute(
                """
                INSERT INTO organizations (organization_id, name)
                VALUES (%s, %s)
                ON CONFLICT (organization_id)
                DO UPDATE SET name = EXCLUDED.name
                """,
                (projected_id, organization_id),
            )
        for user_id, roles in user_roles.items():
            projected_id = _projection_uuid("user", user_id)
            cursor.execute(
                """
                INSERT INTO users (user_id, external_id, role, active, created_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (external_id)
                DO UPDATE SET role = EXCLUDED.role, active = EXCLUDED.active
                """,
                (
                    projected_id,
                    user_id,
                    ",".join(sorted(roles)),
                    self.users.get(user_id).active if user_id in self.users else True,
                    user_created.get(user_id) or datetime.now(UTC),
                ),
            )

        for project in self.projects.values():
            cursor.execute(
                """
                INSERT INTO projects (
                    project_id, organization_id, name, assessment_type, scope_statement,
                    assessment_period_start, assessment_period_end, criteria_pack_versions,
                    owner_user_id, data_classification, status, created_at,
                    reviewer_user_ids, assets, retention_policy_id
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s,
                        %s::jsonb, %s::jsonb, %s)
                ON CONFLICT (project_id)
                DO UPDATE SET organization_id = EXCLUDED.organization_id,
                    name = EXCLUDED.name, assessment_type = EXCLUDED.assessment_type,
                    scope_statement = EXCLUDED.scope_statement,
                    assessment_period_start = EXCLUDED.assessment_period_start,
                    assessment_period_end = EXCLUDED.assessment_period_end,
                    criteria_pack_versions = EXCLUDED.criteria_pack_versions,
                    owner_user_id = EXCLUDED.owner_user_id,
                    data_classification = EXCLUDED.data_classification,
                    status = EXCLUDED.status,
                    reviewer_user_ids = EXCLUDED.reviewer_user_ids,
                    assets = EXCLUDED.assets,
                    retention_policy_id = EXCLUDED.retention_policy_id
                """,
                (
                    project.project_id,
                    _projection_uuid("organization", project.organization_id),
                    project.name,
                    project.assessment_type,
                    project.scope_statement,
                    project.assessment_period.start,
                    project.assessment_period.end,
                    _encoded(project.criteria_pack_versions),
                    _projection_uuid("user", project.owner_user_id),
                    project.data_classification,
                    project.status,
                    project.created_at,
                    _encoded(project.reviewer_user_ids),
                    _encoded(project.assets),
                    project.retention_policy_id,
                ),
            )
            members = dict(self.project_acl.get(project.project_id, {}))
            members.setdefault(project.owner_user_id, "owner")
            for reviewer_id in project.reviewer_user_ids:
                members.setdefault(reviewer_id, "reviewer")
            for user_id, role in members.items():
                cursor.execute(
                    """
                    INSERT INTO project_members (project_id, user_id, role, created_at)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (project_id, user_id)
                    DO UPDATE SET role = EXCLUDED.role
                    """,
                    (
                        project.project_id,
                        _projection_uuid("user", user_id),
                        role,
                        project.created_at,
                    ),
                )

        for evidence in self.evidence.values():
            cursor.execute(
                """
                INSERT INTO evidence (evidence_id, project_id, evidence_type, created_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (evidence_id)
                DO UPDATE SET project_id = EXCLUDED.project_id,
                              evidence_type = EXCLUDED.evidence_type
                """,
                (
                    evidence.evidence_id,
                    evidence.project_id,
                    evidence.evidence_type,
                    evidence.created_at,
                ),
            )
            cursor.execute(
                """
                INSERT INTO evidence_versions (
                    evidence_version_id, evidence_id, object_id, file_name, sha256,
                    size_bytes, scan_status, parse_state, ingest_status,
                    supersedes_version_id, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (evidence_version_id)
                DO UPDATE SET evidence_id = EXCLUDED.evidence_id,
                    object_id = EXCLUDED.object_id, file_name = EXCLUDED.file_name,
                    sha256 = EXCLUDED.sha256, size_bytes = EXCLUDED.size_bytes,
                    scan_status = EXCLUDED.scan_status, parse_state = EXCLUDED.parse_state,
                    ingest_status = EXCLUDED.ingest_status,
                    supersedes_version_id = EXCLUDED.supersedes_version_id
                """,
                (
                    evidence.evidence_version_id,
                    evidence.evidence_id,
                    evidence.object_id,
                    evidence.file_name,
                    evidence.sha256,
                    evidence.size_bytes,
                    evidence.scan_status,
                    evidence.parse_state.value,
                    evidence.ingest_status,
                    evidence.supersedes_version_id,
                    evidence.created_at,
                ),
            )

        for evidence_version_id, artifact in self.artifacts.items():
            cursor.execute(
                """
                INSERT INTO parse_artifacts (
                    parse_artifact_id, evidence_version_id, adapter_id, adapter_version,
                    state, ir_object_id, canonical_hash, warnings, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (parse_artifact_id)
                DO UPDATE SET adapter_id = EXCLUDED.adapter_id,
                    adapter_version = EXCLUDED.adapter_version, state = EXCLUDED.state,
                    ir_object_id = EXCLUDED.ir_object_id,
                    canonical_hash = EXCLUDED.canonical_hash,
                    warnings = EXCLUDED.warnings
                """,
                (
                    _projection_uuid("parse-artifact", str(evidence_version_id)),
                    evidence_version_id,
                    artifact.adapter_id,
                    artifact.adapter_version,
                    artifact.state.value,
                    artifact.ir.document_id if artifact.ir else None,
                    artifact.ir.canonical_hash if artifact.ir else None,
                    _encoded([item.model_dump(mode="json") for item in artifact.warnings]),
                    self.evidence.get(evidence_version_id).created_at
                    if evidence_version_id in self.evidence
                    else None,
                ),
            )

        for evidence_version_id, facts in self.facts.items():
            evidence = self.evidence.get(evidence_version_id)
            for fact in facts.facts:
                cursor.execute(
                    """
                    INSERT INTO extracted_facts (
                        fact_id, evidence_version_id, document_ir_hash, fact_type,
                        raw_value, normalized_value, source_span_ids, confidence, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s)
                    ON CONFLICT (fact_id)
                    DO UPDATE SET raw_value = EXCLUDED.raw_value,
                        normalized_value = EXCLUDED.normalized_value,
                        source_span_ids = EXCLUDED.source_span_ids,
                        confidence = EXCLUDED.confidence
                    """,
                    (
                        fact.fact_id,
                        evidence_version_id,
                        fact.document_ir_hash,
                        fact.fact_type,
                        fact.raw_value,
                        _encoded(fact.normalized_value),
                        _encoded(fact.source_span_ids),
                        fact.confidence,
                        evidence.created_at if evidence else None,
                    ),
                )

        for run in self.runs.values():
            cursor.execute(
                """
                INSERT INTO assessment_runs (
                    run_id, project_id, state, idempotency_key, manifest,
                    created_at, finished_at, cancel_requested_at, cancelled_by,
                    retry_of_run_id, error_code
                )
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id)
                DO UPDATE SET state = EXCLUDED.state,
                    idempotency_key = EXCLUDED.idempotency_key,
                    manifest = EXCLUDED.manifest, finished_at = EXCLUDED.finished_at,
                    cancel_requested_at = EXCLUDED.cancel_requested_at,
                    cancelled_by = EXCLUDED.cancelled_by,
                    retry_of_run_id = EXCLUDED.retry_of_run_id,
                    error_code = EXCLUDED.error_code
                """,
                (
                    run.run_id,
                    run.project_id,
                    run.state,
                    run.idempotency_key,
                    _encoded(run.manifest) if run.manifest else None,
                    run.created_at,
                    run.finished_at,
                    run.cancel_requested_at,
                    run.cancelled_by,
                    run.retry_of_run_id,
                    run.error_code,
                ),
            )
        for finding in self.findings.values():
            cursor.execute(
                """
                INSERT INTO findings (
                    finding_id, rule_id, finding_type, severity, message,
                    source_fact_ids, source_span_ids, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                ON CONFLICT (finding_id)
                DO UPDATE SET rule_id = EXCLUDED.rule_id,
                    finding_type = EXCLUDED.finding_type, severity = EXCLUDED.severity,
                    message = EXCLUDED.message, source_fact_ids = EXCLUDED.source_fact_ids,
                    source_span_ids = EXCLUDED.source_span_ids
                """,
                (
                    finding.finding_id,
                    finding.rule_id,
                    finding.finding_type.value,
                    finding.severity,
                    finding.message,
                    _encoded([str(item) for item in finding.source_fact_ids]),
                    _encoded(finding.source_span_ids),
                    finding.updated_at,
                ),
            )
        for link in self.links.values():
            cursor.execute(
                """
                INSERT INTO evidence_links (
                    link_id, control_id, evidence_version_id, locator, quote, relation,
                    score, origin, locked, excluded, created_by, created_at
                )
                VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (link_id)
                DO UPDATE SET locator = EXCLUDED.locator, quote = EXCLUDED.quote,
                    relation = EXCLUDED.relation, score = EXCLUDED.score,
                    origin = EXCLUDED.origin, locked = EXCLUDED.locked,
                    excluded = EXCLUDED.excluded
                """,
                (
                    link.link_id,
                    link.control_id,
                    link.evidence_version_id,
                    _encoded(link.locator),
                    link.quote,
                    link.relation,
                    link.score,
                    link.origin,
                    link.locked,
                    link.excluded,
                    link.created_by,
                    link.created_at,
                ),
            )
        for assessment in self.assessments.values():
            cursor.execute(
                """
                INSERT INTO control_assessments (
                    assessment_id, run_id, control_id, applicability, verdict, review_state,
                    evidence_link_ids, finding_ids, decision_confidence, proposal_reason,
                    reason_code
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                ON CONFLICT (assessment_id)
                DO UPDATE SET applicability = EXCLUDED.applicability,
                    verdict = EXCLUDED.verdict, review_state = EXCLUDED.review_state,
                    evidence_link_ids = EXCLUDED.evidence_link_ids,
                    finding_ids = EXCLUDED.finding_ids,
                    decision_confidence = EXCLUDED.decision_confidence,
                    proposal_reason = EXCLUDED.proposal_reason,
                    reason_code = EXCLUDED.reason_code
                """,
                (
                    assessment.assessment_id,
                    assessment.run_id,
                    assessment.control_id,
                    assessment.applicability.value,
                    assessment.verdict.value,
                    assessment.review_state.value,
                    _encoded([str(item) for item in assessment.evidence_link_ids]),
                    _encoded([str(item) for item in assessment.finding_ids]),
                    assessment.decision_confidence,
                    assessment.proposal_reason,
                    assessment.reason_code,
                ),
            )
        for review in self.reviews.values():
            cursor.execute(
                """
                INSERT INTO review_decisions (
                    decision_id, assessment_id, reviewer_id, action, final_verdict,
                    reason, reason_code, final_applicability, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (decision_id)
                DO UPDATE SET action = EXCLUDED.action,
                    final_verdict = EXCLUDED.final_verdict, reason = EXCLUDED.reason,
                    reason_code = EXCLUDED.reason_code,
                    final_applicability = EXCLUDED.final_applicability
                """,
                (
                    review.decision_id,
                    review.assessment_id,
                    _projection_uuid("user", review.reviewer_id),
                    review.action,
                    review.final_verdict.value,
                    review.reason,
                    review.reason_code,
                    review.final_applicability.value if review.final_applicability else None,
                    review.created_at,
                ),
            )
        for remediation in self.remediations.values():
            cursor.execute(
                """
                INSERT INTO remediation_requests (
                    remediation_id, project_id, finding_id, assignee_id, due_date,
                    request_text, required_evidence_type, response_text,
                    response_evidence_version_ids, state, resolution_reason,
                    created_by, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
                ON CONFLICT (remediation_id)
                DO UPDATE SET assignee_id = EXCLUDED.assignee_id,
                    due_date = EXCLUDED.due_date, response_text = EXCLUDED.response_text,
                    response_evidence_version_ids = EXCLUDED.response_evidence_version_ids,
                    state = EXCLUDED.state, resolution_reason = EXCLUDED.resolution_reason,
                    updated_at = EXCLUDED.updated_at
                """,
                (
                    remediation.remediation_id,
                    remediation.project_id,
                    remediation.finding_id,
                    remediation.assignee_id,
                    remediation.due_date,
                    remediation.request_text,
                    remediation.required_evidence_type,
                    remediation.response_text,
                    _encoded([str(item) for item in remediation.response_evidence_version_ids]),
                    remediation.state,
                    remediation.resolution_reason,
                    remediation.created_by,
                    remediation.created_at,
                    remediation.updated_at,
                ),
            )
        for report in self.reports.values():
            object_ids = report.artifact_object_ids
            if not all(key in object_ids for key in ("json", "html", "pdf")):
                continue
            cursor.execute(
                """
                INSERT INTO reports (
                    report_id, project_id, run_id, revision, snapshot_hash, signature,
                    public_key, json_object_id, html_object_id, pdf_object_id, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (report_id) DO NOTHING
                """,
                (
                    report.report_id,
                    report.project_id,
                    report.run_id,
                    report.revision,
                    report.snapshot_hash,
                    report.signature,
                    report.public_key,
                    object_ids["json"],
                    object_ids["html"],
                    object_ids["pdf"],
                    report.created_at,
                ),
            )
        for event in self.audit.events:
            cursor.execute(
                """
                INSERT INTO audit_events (
                    event_id, event_type, actor_id, project_id, payload,
                    previous_hash, event_hash, created_at
                )
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                ON CONFLICT (event_id) DO NOTHING
                """,
                (
                    event.event_id,
                    event.event_type,
                    _projection_uuid("user", event.actor_id),
                    event.project_id,
                    _encoded(event.payload),
                    event.previous_hash,
                    event.event_hash,
                    event.created_at,
                ),
            )

    def _flush_cursor(self, cursor: Any) -> None:
        for kind, values in (
            ("project", self.projects),
            ("evidence", self.evidence),
            ("upload", self.upload_sessions),
            ("artifact", self.artifacts),
            ("fact", self.facts),
            ("run", self.runs),
            ("assessment", self.assessments),
            ("finding", self.findings),
            ("link", self.links),
            ("review", self.reviews),
            ("remediation", self.remediations),
            ("report", self.reports),
            ("destruction_request", self.destruction_requests),
        ):
            for object_id, value in values.items():
                self._upsert_object(cursor, kind, object_id, value)
        for pack_key, manifest in self.criteria_packs.items():
            cursor.execute(
                """
                INSERT INTO runtime_criteria_packs
                    (pack_key, payload, active, retired, lifecycle_state)
                VALUES (%s, %s::jsonb, %s, %s, %s)
                ON CONFLICT (pack_key)
                DO UPDATE SET payload = EXCLUDED.payload,
                              active = EXCLUDED.active,
                              retired = EXCLUDED.retired,
                              lifecycle_state = EXCLUDED.lifecycle_state,
                              updated_at = now()
                """,
                (
                    pack_key,
                    _encoded(manifest),
                    (
                        pack_key in self.criteria_pack_active_keys
                        or pack_key == self.criteria_pack_active
                    ),
                    self.criteria_pack_lifecycle.get(pack_key) == "RETIRED",
                    self.criteria_pack_lifecycle.get(pack_key, "REGISTERED"),
                ),
            )
        for project_id, members in self.project_acl.items():
            for user_id, role in members.items():
                cursor.execute(
                    """
                    INSERT INTO runtime_project_acl (project_id, user_id, role)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (project_id, user_id)
                    DO UPDATE SET role = EXCLUDED.role
                    """,
                    (project_id, user_id, role),
                )
        for user_id, user in self.users.items():
            cursor.execute(
                """
                INSERT INTO runtime_users (user_id, payload)
                VALUES (%s, %s::jsonb)
                ON CONFLICT (user_id)
                DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()
                """,
                (user_id, _encoded(user)),
            )
        for policy_id, policy in self.retention_policies.items():
            cursor.execute(
                """
                INSERT INTO runtime_retention_policies (policy_id, payload)
                VALUES (%s, %s::jsonb)
                ON CONFLICT (policy_id)
                DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()
                """,
                (policy_id, _encoded(policy)),
            )
        for key, value in self.idempotency.items():
            self._upsert_idempotency(cursor, key, value)
        for event in self.audit.events:
            cursor.execute(
                """
                INSERT INTO runtime_audit_events (event_id, payload)
                VALUES (%s, %s::jsonb)
                ON CONFLICT (event_id) DO NOTHING
                """,
                (event.event_id, _encoded(event)),
            )
        for checkpoint in self.audit.checkpoints:
            cursor.execute(
                """
                INSERT INTO runtime_audit_checkpoints (checkpoint_hash, payload)
                VALUES (%s, %s::jsonb)
                ON CONFLICT (checkpoint_hash) DO NOTHING
                """,
                (canonical_hash(checkpoint), _encoded(checkpoint)),
            )
        self._flush_normalized_cursor(cursor)

    def flush(self) -> None:
        """Write the complete in-process snapshot in one transaction.

        ponytail: O(n) snapshot is adequate for pilot-sized projects; replace
        with dirty-set writes when measured workloads exceed the gate.
        """
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                self._flush_cursor(cursor)

    def _upsert_idempotency(self, cursor: Any, key: str, value: Any) -> None:
        cursor.execute(
            """
            INSERT INTO runtime_idempotency (idempotency_key, payload)
            VALUES (%s, %s::jsonb)
            ON CONFLICT (idempotency_key)
            DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()
            """,
            (
                key,
                _encoded(
                    {
                        "type": value.__class__.__name__,
                        "value": value.model_dump(mode="python")
                        if hasattr(value, "model_dump")
                        else value,
                    }
                ),
            ),
        )

    def load_state(self) -> None:
        """Restore only validated domain objects from the runtime tables."""
        self.projects.clear()
        self.evidence.clear()
        self.evidence_by_project.clear()
        self.upload_sessions.clear()
        self.artifacts.clear()
        self.facts.clear()
        self.runs.clear()
        self.assessments.clear()
        self.findings.clear()
        self.links.clear()
        self.reviews.clear()
        self.remediations.clear()
        self.reports.clear()
        self.destruction_requests.clear()
        self.users.clear()
        self.retention_policies.clear()
        self.criteria_packs.clear()
        self.criteria_pack_active = None
        self.criteria_pack_active_keys.clear()
        self.criteria_pack_lifecycle.clear()
        self.project_acl.clear()
        self.idempotency.clear()
        with self._transaction() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT kind, object_id, payload FROM runtime_objects")
                rows = cursor.fetchall()
                cursor.execute("SELECT project_id, user_id, role FROM runtime_project_acl")
                acl_rows = cursor.fetchall()
                cursor.execute("SELECT idempotency_key, payload FROM runtime_idempotency")
                idempotency_rows = cursor.fetchall()
                cursor.execute(
                    "SELECT pack_key, payload, active, retired, lifecycle_state "
                    "FROM runtime_criteria_packs"
                )
                criteria_rows = cursor.fetchall()
                cursor.execute("SELECT payload FROM runtime_audit_events ORDER BY sequence")
                audit_rows = cursor.fetchall()
                cursor.execute(
                    "SELECT payload FROM runtime_audit_checkpoints ORDER BY checkpoint_id"
                )
                checkpoint_rows = cursor.fetchall()
                cursor.execute("SELECT user_id, payload FROM runtime_users")
                user_rows = cursor.fetchall()
                cursor.execute("SELECT policy_id, payload FROM runtime_retention_policies")
                retention_rows = cursor.fetchall()
        models = {
            "project": Project,
            "evidence": EvidenceVersion,
            "upload": UploadSession,
            "artifact": ParseArtifact,
            "fact": DocumentFacts,
            "run": AssessmentRun,
            "assessment": ControlAssessment,
            "finding": Finding,
            "link": EvidenceLink,
            "review": ReviewDecision,
            "remediation": RemediationRequest,
            "report": ReportSnapshot,
            "destruction_request": DestructionRequest,
        }
        for kind, object_id, raw_payload in rows:
            model_type = models.get(kind)
            if model_type is None:
                continue
            payload = raw_payload if not isinstance(raw_payload, str) else json.loads(raw_payload)
            value = model_type.model_validate(_json_restore(payload))
            key = UUID(str(object_id))
            if kind == "project":
                self.projects[key] = value
                self.project_acl.setdefault(key, {value.owner_user_id: "owner"})
                self.evidence_by_project.setdefault(key, [])
            elif kind == "evidence":
                self.evidence[key] = value
                self.evidence_by_project.setdefault(value.project_id, []).append(key)
            elif kind == "upload":
                self.upload_sessions[key] = value
            elif kind == "artifact":
                self.artifacts[key] = value
            elif kind == "fact":
                self.facts[key] = value
            elif kind == "run":
                self.runs[key] = value
            elif kind == "assessment":
                self.assessments[key] = value
            elif kind == "finding":
                self.findings[key] = value
            elif kind == "link":
                self.links[key] = value
            elif kind == "review":
                self.reviews[key] = value
            elif kind == "remediation":
                self.remediations[key] = value
            elif kind == "report":
                self.reports[key] = value
            elif kind == "destruction_request":
                self.destruction_requests[key] = value
        self.users = {
            str(user_id): UserAccount.model_validate(_restore_payload(payload))
            for user_id, payload in user_rows
        }
        self.retention_policies = {
            str(policy_id): RetentionPolicy.model_validate(_restore_payload(payload))
            for policy_id, payload in retention_rows
        }
        for project_id, user_id, role in acl_rows:
            self.project_acl.setdefault(UUID(str(project_id)), {})[user_id] = role
        for _project_id, evidence_ids in self.evidence_by_project.items():
            evidence_ids.sort(key=lambda item: self.evidence[item].created_at)
        model_types = {
            name: model
            for name, model in {
                "Project": Project,
                "EvidenceVersion": EvidenceVersion,
                "AssessmentRun": AssessmentRun,
                "ReviewDecision": ReviewDecision,
                "ReportSnapshot": ReportSnapshot,
            }.items()
        }
        for key, raw_payload in idempotency_rows:
            payload = raw_payload if not isinstance(raw_payload, str) else json.loads(raw_payload)
            payload = _json_restore(payload)
            value = payload.get("value") if isinstance(payload, dict) else payload
            type_name = payload.get("type") if isinstance(payload, dict) else None
            model_type = model_types.get(type_name)
            self.idempotency[key] = model_type.model_validate(value) if model_type else value
        self.criteria_packs = {
            str(pack_key): _json_restore(
                raw_payload if not isinstance(raw_payload, str) else json.loads(raw_payload)
            )
            for pack_key, raw_payload, _active, _retired, _state in criteria_rows
        }
        self.criteria_pack_active_keys = {
            str(pack_key)
            for pack_key, _payload, active, _retired, _state in criteria_rows
            if active
        }
        self.criteria_pack_active = (
            sorted(self.criteria_pack_active_keys)[-1]
            if self.criteria_pack_active_keys
            else None
        )
        self.criteria_pack_lifecycle = {
            str(pack_key): str(state or "REGISTERED")
            for pack_key, _payload, _active, _retired, state in criteria_rows
        }
        self.audit.events = []
        for (raw_payload,) in audit_rows:
            payload = raw_payload if not isinstance(raw_payload, str) else json.loads(raw_payload)
            self.audit.events.append(AuditEvent.model_validate(_json_restore(payload)))
        self.audit.checkpoints = []
        for (raw_payload,) in checkpoint_rows:
            payload = raw_payload if not isinstance(raw_payload, str) else json.loads(raw_payload)
            self.audit.checkpoints.append(_json_restore(payload))
