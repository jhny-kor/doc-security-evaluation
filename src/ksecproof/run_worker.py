"""Polling worker for queued assessment runs."""

from __future__ import annotations

import argparse
import time
from uuid import UUID

from .postgres_store import PostgresStore
from .service import KSecProofService


def process_one(store: PostgresStore, service: KSecProofService, worker_id: str) -> bool:
    # The API and worker are separate processes.  Refresh the durable snapshot
    # before claiming so runs created after worker startup are visible.
    store.load_state()
    job = store.claim_run_job(worker_id)
    if job is None:
        return False
    try:
        if job.kind != "assessment_run":
            raise ValueError(f"unsupported job kind: {job.kind}")
        service.execute_run(
            UUID(str(job.payload["run_id"])),
            str(job.payload["actor_id"]),
            role=str(job.payload.get("role", "operator")),
        )
    except Exception as exc:
        store.finish_run_job(job, worker_id, success=False, error=type(exc).__name__)
    else:
        store.finish_run_job(job, worker_id, success=True)
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker-id", default="assessment-worker")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    if args.poll_seconds < 0:
        parser.error("--poll-seconds must be non-negative")
    store = PostgresStore.from_env()
    service = KSecProofService(store)
    while True:
        processed = process_one(store, service, args.worker_id)
        if args.once or not processed:
            if args.once:
                return 0
            time.sleep(args.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
