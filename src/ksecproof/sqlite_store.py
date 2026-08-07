"""SQLite-backed local runtime store for the Windows Technical Alpha bundle."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from threading import RLock
from uuid import UUID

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
from .postgres_store import _encoded, _json_restore
from .storage import MemoryStore


class SQLiteStore(MemoryStore):
    """Durable single-node store that needs no service outside the EXE.

    It intentionally has no worker queue. Local runs execute synchronously and
    the complete validated in-memory snapshot is committed after each mutation.
    """

    schema_version = "sqlite-1"
    queue_runs = False

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        object_root: str | os.PathLike[str] | None = None,
        load: bool = True,
        require_encryption: bool = True,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        self._lock = RLock()
        super().__init__(object_root, require_encryption=require_encryption)
        self._initialize()
        if load:
            self.load_state()

    @classmethod
    def from_env(cls) -> SQLiteStore:
        data_root = Path(os.getenv("KSECPROOF_DATA_ROOT", "var/ksecproof"))
        path = Path(os.getenv("KSECPROOF_SQLITE_PATH", str(data_root / "ksecproof.sqlite3")))
        object_root = os.getenv("KSECPROOF_OBJECT_ROOT", str(data_root / "objects"))
        return cls(path, object_root=object_root, load=True, require_encryption=True)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS runtime_objects (
                    kind TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (kind, object_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_project_acl (
                    project_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    PRIMARY KEY (project_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_idempotency (
                    idempotency_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS runtime_criteria_packs (
                    pack_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 0,
                    retired INTEGER NOT NULL DEFAULT 0,
                    lifecycle_state TEXT NOT NULL DEFAULT 'REGISTERED',
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS runtime_audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runtime_audit_checkpoints (
                    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    checkpoint_hash TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runtime_users (
                    user_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS runtime_retention_policies (
                    policy_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            columns = {
                str(row[1])
                for row in connection.execute("PRAGMA table_info(runtime_criteria_packs)")
            }
            if "retired" not in columns:
                connection.execute(
                    "ALTER TABLE runtime_criteria_packs "
                    "ADD COLUMN retired INTEGER NOT NULL DEFAULT 0"
                )
            if "lifecycle_state" not in columns:
                connection.execute(
                    "ALTER TABLE runtime_criteria_packs "
                    "ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'REGISTERED'"
                )

    def health_check(self) -> bool:
        try:
            with self._connect() as connection:
                return connection.execute("SELECT 1").fetchone()[0] == 1
        except sqlite3.Error:
            return False

    def flush(self) -> None:
        """Commit the current state atomically.

        ponytail: full snapshot is O(n); replace with dirty-set writes only
        after a measured local workload exceeds the Windows pilot gate.
        """
        rows = (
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
        )
        with self._lock, self._connect() as connection:
            for kind, values in rows:
                connection.executemany(
                    """
                    INSERT INTO runtime_objects (kind, object_id, payload)
                    VALUES (?, ?, ?)
                    ON CONFLICT(kind, object_id) DO UPDATE SET
                        payload = excluded.payload, updated_at = CURRENT_TIMESTAMP
                    """,
                    [
                        (kind, str(object_id), _encoded(value))
                        for object_id, value in values.items()
                    ],
                )
            for project_id, members in self.project_acl.items():
                connection.executemany(
                    """
                    INSERT INTO runtime_project_acl (project_id, user_id, role)
                    VALUES (?, ?, ?)
                    ON CONFLICT(project_id, user_id) DO UPDATE SET role = excluded.role
                    """,
                    [(str(project_id), user_id, role) for user_id, role in members.items()],
                )
            connection.executemany(
                """
                INSERT INTO runtime_idempotency (idempotency_key, payload)
                VALUES (?, ?)
                ON CONFLICT(idempotency_key) DO UPDATE SET
                    payload = excluded.payload, updated_at = CURRENT_TIMESTAMP
                """,
                [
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
                    )
                    for key, value in self.idempotency.items()
                ],
            )
            connection.executemany(
                """
                INSERT INTO runtime_users (user_id, payload)
                VALUES (?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    payload = excluded.payload, updated_at = CURRENT_TIMESTAMP
                """,
                [(user_id, _encoded(value)) for user_id, value in self.users.items()],
            )
            connection.executemany(
                """
                INSERT INTO runtime_retention_policies (policy_id, payload)
                VALUES (?, ?)
                ON CONFLICT(policy_id) DO UPDATE SET
                    payload = excluded.payload, updated_at = CURRENT_TIMESTAMP
                """,
                [
                    (policy_id, _encoded(value))
                    for policy_id, value in self.retention_policies.items()
                ],
            )
            connection.executemany(
                """
                INSERT INTO runtime_criteria_packs
                    (pack_key, payload, active, retired, lifecycle_state)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(pack_key) DO UPDATE SET
                    payload = excluded.payload,
                    active = excluded.active,
                    retired = excluded.retired,
                    lifecycle_state = excluded.lifecycle_state,
                    updated_at = CURRENT_TIMESTAMP
                """,
                [
                    (
                        key,
                        _encoded(value),
                        int(
                            key in self.criteria_pack_active_keys
                            or key == self.criteria_pack_active
                        ),
                        int(self.criteria_pack_lifecycle.get(key) == "RETIRED"),
                        self.criteria_pack_lifecycle.get(key, "REGISTERED"),
                    )
                    for key, value in self.criteria_packs.items()
                ],
            )
            connection.executemany(
                """
                INSERT INTO runtime_audit_events (event_id, payload)
                VALUES (?, ?)
                ON CONFLICT(event_id) DO NOTHING
                """,
                [(str(event.event_id), _encoded(event)) for event in self.audit.events],
            )
            connection.executemany(
                """
                INSERT INTO runtime_audit_checkpoints (checkpoint_hash, payload)
                VALUES (?, ?)
                ON CONFLICT(checkpoint_hash) DO NOTHING
                """,
                [
                    (canonical_hash(checkpoint), _encoded(checkpoint))
                    for checkpoint in self.audit.checkpoints
                ],
            )

    def load_state(self) -> None:
        """Restore validated domain objects from the local database."""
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
        self.audit.events.clear()
        self.audit.checkpoints.clear()
        with self._lock, self._connect() as connection:
            object_rows = connection.execute(
                "SELECT kind, object_id, payload FROM runtime_objects"
            ).fetchall()
            acl_rows = connection.execute(
                "SELECT project_id, user_id, role FROM runtime_project_acl"
            ).fetchall()
            idempotency_rows = connection.execute(
                "SELECT idempotency_key, payload FROM runtime_idempotency"
            ).fetchall()
            criteria_rows = connection.execute(
                "SELECT pack_key, payload, active, retired, lifecycle_state "
                "FROM runtime_criteria_packs"
            ).fetchall()
            audit_rows = connection.execute(
                "SELECT payload FROM runtime_audit_events ORDER BY sequence"
            ).fetchall()
            checkpoint_rows = connection.execute(
                "SELECT payload FROM runtime_audit_checkpoints ORDER BY checkpoint_id"
            ).fetchall()
            user_rows = connection.execute("SELECT user_id, payload FROM runtime_users").fetchall()
            retention_rows = connection.execute(
                "SELECT policy_id, payload FROM runtime_retention_policies"
            ).fetchall()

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
        for row in object_rows:
            model_type = models.get(row["kind"])
            if model_type is None:
                continue
            value = model_type.model_validate(_json_restore(json.loads(row["payload"])))
            object_id = UUID(str(row["object_id"]))
            if row["kind"] == "project":
                self.projects[object_id] = value
                self.project_acl.setdefault(object_id, {value.owner_user_id: "owner"})
                self.evidence_by_project.setdefault(object_id, [])
            elif row["kind"] == "evidence":
                self.evidence[object_id] = value
                self.evidence_by_project.setdefault(value.project_id, []).append(object_id)
            elif row["kind"] == "upload":
                self.upload_sessions[object_id] = value
            elif row["kind"] == "artifact":
                self.artifacts[object_id] = value
            elif row["kind"] == "fact":
                self.facts[object_id] = value
            elif row["kind"] == "run":
                self.runs[object_id] = value
            elif row["kind"] == "assessment":
                self.assessments[object_id] = value
            elif row["kind"] == "finding":
                self.findings[object_id] = value
            elif row["kind"] == "link":
                self.links[object_id] = value
            elif row["kind"] == "review":
                self.reviews[object_id] = value
            elif row["kind"] == "remediation":
                self.remediations[object_id] = value
            elif row["kind"] == "report":
                self.reports[object_id] = value
            elif row["kind"] == "destruction_request":
                self.destruction_requests[object_id] = value
        self.users = {
            row["user_id"]: UserAccount.model_validate(_json_restore(json.loads(row["payload"])))
            for row in user_rows
        }
        self.retention_policies = {
            row["policy_id"]: RetentionPolicy.model_validate(
                _json_restore(json.loads(row["payload"]))
            )
            for row in retention_rows
        }
        for row in acl_rows:
            self.project_acl.setdefault(UUID(str(row["project_id"])), {})[row["user_id"]] = row[
                "role"
            ]
        for evidence_ids in self.evidence_by_project.values():
            evidence_ids.sort(key=lambda item: self.evidence[item].created_at)

        model_types = {
            "Project": Project,
            "EvidenceVersion": EvidenceVersion,
            "AssessmentRun": AssessmentRun,
            "ReviewDecision": ReviewDecision,
            "ReportSnapshot": ReportSnapshot,
        }
        for row in idempotency_rows:
            payload = _json_restore(json.loads(row["payload"]))
            value = payload.get("value") if isinstance(payload, dict) else payload
            model_type = model_types.get(payload.get("type")) if isinstance(payload, dict) else None
            self.idempotency[row["idempotency_key"]] = (
                model_type.model_validate(value) if model_type else value
            )
        self.audit.events = [
            AuditEvent.model_validate(_json_restore(json.loads(row["payload"])))
            for row in audit_rows
        ]
        self.audit.checkpoints = [
            _json_restore(json.loads(row["payload"])) for row in checkpoint_rows
        ]
        self.criteria_packs = {
            row["pack_key"]: _json_restore(json.loads(row["payload"])) for row in criteria_rows
        }
        self.criteria_pack_active_keys = {
            str(row["pack_key"]) for row in criteria_rows if row["active"]
        }
        self.criteria_pack_active = (
            sorted(self.criteria_pack_active_keys)[-1]
            if self.criteria_pack_active_keys
            else None
        )
        self.criteria_pack_lifecycle = {
            row["pack_key"]: str(row["lifecycle_state"] or "REGISTERED") for row in criteria_rows
        }
