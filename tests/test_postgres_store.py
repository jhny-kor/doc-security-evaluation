from __future__ import annotations

from contextlib import contextmanager
from datetime import date
from unittest.mock import MagicMock
from uuid import UUID, uuid4

from ksecproof.domain import AssessmentPeriod, EvidenceVersion, ParseState, Project
from ksecproof.postgres_store import PostgresStore


def fake_connection(*rows: tuple[object, ...]) -> tuple[MagicMock, MagicMock]:
    @contextmanager
    def transaction():
        yield

    connection = MagicMock()
    cursor = MagicMock()
    cursor.fetchone.side_effect = list(rows)
    connection.cursor.return_value.__enter__.return_value = cursor
    connection.transaction.side_effect = transaction
    return connection, cursor


def test_health_check_works_without_psycopg_or_database() -> None:
    store = PostgresStore()
    assert store.health_check() is False


def test_idempotency_returns_first_value_for_duplicate() -> None:
    connection, cursor = fake_connection(({"run_id": "first"},), ({"run_id": "first"},))
    store = PostgresStore("postgresql://test", connect=lambda _: connection)

    first = store.claim_idempotency("run", "request-1", {"run_id": "first"})
    cursor.fetchone.side_effect = [None, ({"run_id": "first"},)]
    second = store.claim_idempotency("run", "request-1", {"run_id": "second"})

    assert first.created is True
    assert second.created is False
    assert second.value == {"run_id": "first"}
    assert cursor.execute.call_count == 3


def test_claim_job_maps_row_and_uses_worker_lease() -> None:
    job_id = uuid4()
    connection, cursor = fake_connection(
        (job_id, "parse", {"evidence_version_id": "v1"}, 1, "RUNNING", "w1")
    )
    store = PostgresStore("postgresql://test", connect=lambda _: connection)

    job = store.claim_job("w1", lease_seconds=60)

    assert job is not None
    assert job.job_id == UUID(str(job_id))
    assert job.kind == "parse"
    assert job.payload == {"evidence_version_id": "v1"}
    assert job.attempts == 1
    assert cursor.execute.call_args.args[1] == (60, "w1")


def test_load_state_replaces_cached_runtime_objects_before_restore(tmp_path) -> None:
    store = PostgresStore(object_root=tmp_path)
    store.projects[uuid4()] = object()
    store.runs[uuid4()] = object()

    store._transaction = MagicMock(side_effect=RuntimeError("no database"))

    try:
        store.load_state()
    except RuntimeError as exc:
        assert str(exc) == "no database"

    assert store.projects == {}
    assert store.runs == {}


def test_normalized_projection_writes_project_and_audit_contract(tmp_path) -> None:
    store = PostgresStore(object_root=tmp_path)
    project = Project(
        name="projection",
        organization_id="org-a",
        assessment_period=AssessmentPeriod(start=date(2026, 1, 1), end=date(2026, 12, 31)),
    )
    store.add_project(project)
    store.audit.append("PROJECT_CREATED", project.owner_user_id, {}, project.project_id)
    cursor = MagicMock()

    store._flush_normalized_cursor(cursor)

    statements = [call.args[0] for call in cursor.execute.call_args_list]
    assert any("INSERT INTO organizations" in statement for statement in statements)
    assert any("INSERT INTO projects" in statement for statement in statements)
    assert any("INSERT INTO project_members" in statement for statement in statements)
    assert any("INSERT INTO audit_events" in statement for statement in statements)


def test_normalized_parse_projection_links_document_ir(tmp_path) -> None:
    store = PostgresStore(object_root=tmp_path)
    evidence_version_id = uuid4()
    document_id = uuid4()
    artifact = MagicMock(
        evidence_version_id=evidence_version_id,
        adapter_id="fixture-parser",
        adapter_version="1.0.0",
        state=ParseState.PARSED,
        warnings=[],
        ir=MagicMock(document_id=document_id, canonical_hash="a" * 64),
    )
    store.artifacts[evidence_version_id] = artifact
    cursor = MagicMock()

    store._flush_normalized_cursor(cursor)

    parse_call = next(
        call
        for call in cursor.execute.call_args_list
        if "INSERT INTO parse_artifacts" in call.args[0]
    )
    assert parse_call.args[1][5] == document_id


def test_normalized_evidence_projection_preserves_ingest_status(tmp_path) -> None:
    store = PostgresStore(object_root=tmp_path)
    evidence = EvidenceVersion(
        project_id=uuid4(),
        file_name="retained.hwp",
        object_id=uuid4(),
        sha256="a" * 64,
        size_bytes=10,
        ingest_status="DELETED",
    )
    store.evidence[evidence.evidence_version_id] = evidence
    cursor = MagicMock()

    store._flush_normalized_cursor(cursor)

    evidence_call = next(
        call
        for call in cursor.execute.call_args_list
        if "INSERT INTO evidence_versions" in call.args[0]
    )
    assert evidence_call.args[1][8] == "DELETED"
