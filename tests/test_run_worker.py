from __future__ import annotations

from unittest.mock import MagicMock
from uuid import uuid4

from ksecproof.postgres_store import Job
from ksecproof.run_worker import process_one


def test_run_worker_refreshes_state_before_claiming_new_runs() -> None:
    events: list[str] = []
    run_id = uuid4()
    job = Job(
        job_id=uuid4(),
        kind="assessment_run",
        payload={"run_id": str(run_id), "actor_id": "owner", "role": "operator"},
        attempts=1,
        status="RUNNING",
        worker_id="worker-1",
    )
    store = MagicMock()
    store.load_state.side_effect = lambda: events.append("load")
    store.claim_run_job.side_effect = lambda _worker_id: events.append("claim") or job
    store.finish_run_job.side_effect = lambda *_args, **_kwargs: events.append("finish") or True
    service = MagicMock()
    service.execute_run.side_effect = lambda *_args, **_kwargs: events.append("execute")

    assert process_one(store, service, "worker-1")
    assert events == ["load", "claim", "execute", "finish"]
    service.execute_run.assert_called_once_with(run_id, "owner", role="operator")


def test_run_worker_closes_run_when_service_fails_before_domain_guard() -> None:
    run_id = uuid4()
    project_id = uuid4()
    job = Job(
        job_id=uuid4(),
        kind="assessment_run",
        payload={"run_id": str(run_id), "actor_id": "owner", "role": "operator"},
        attempts=1,
        status="RUNNING",
        worker_id="worker-1",
    )
    run = MagicMock(state="PENDING", run_id=run_id, project_id=project_id)
    store = MagicMock()
    store.runs = {run_id: run}
    store.claim_run_job.return_value = job
    service = MagicMock()
    service.execute_run.side_effect = RuntimeError("worker setup failed")

    assert process_one(store, service, "worker-1")

    assert run.state == "FAILED_PERMANENT"
    assert run.error_code == "WORKER_RUN_FAILED"
    assert run.finished_at is not None
    store.flush.assert_called_once_with()
    store.finish_run_job.assert_called_once_with(
        job, "worker-1", success=False, error="RuntimeError"
    )


def test_run_worker_finishes_malformed_job_without_crashing() -> None:
    job = Job(
        job_id=uuid4(),
        kind="assessment_run",
        payload={"run_id": "not-a-uuid"},
        attempts=1,
        status="RUNNING",
        worker_id="worker-1",
    )
    store = MagicMock()
    store.claim_run_job.return_value = job

    assert process_one(store, MagicMock(), "worker-1")

    store.finish_run_job.assert_called_once_with(
        job, "worker-1", success=False, error="ValueError"
    )
