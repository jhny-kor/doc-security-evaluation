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
