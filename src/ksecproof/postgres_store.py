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
from datetime import date, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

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
    UserAccount,
)
from .facts import DocumentFacts
from .storage import MemoryStore

ConnectionFactory = Callable[[str], Any]
_BYTES_KEY = "__ksecproof_bytes_b64__"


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


class PostgresStore(MemoryStore):
    """Durable store with an atomic PostgreSQL polling queue."""

    schema_version = "008"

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

    def _flush_cursor(self, cursor: Any) -> None:
        for kind, values in (
            ("project", self.projects),
            ("evidence", self.evidence),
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
        cursor.execute("UPDATE runtime_criteria_packs SET active = false WHERE active")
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
                    pack_key == self.criteria_pack_active,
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
        self.criteria_pack_active = next(
            (
                str(pack_key)
                for pack_key, _payload, active, _retired, _state in criteria_rows
                if active
            ),
            None,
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
