from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.service import KSecProofService
from ksecproof.storage import MemoryStore

from .helpers import pdf_bytes


def test_resumable_upload_persists_offset_and_seals_evidence(tmp_path) -> None:
    store = MemoryStore(tmp_path / "objects")
    client = TestClient(create_app(KSecProofService(store)))
    headers = {"X-KSecProof-User": "owner"}
    project = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "name": "chunked",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    data = pdf_bytes(*[f"line {index:05d} {'x' * 100}" for index in range(6_000)])
    assert len(data) > 256 * 1024
    digest = hashlib.sha256(data).hexdigest()

    started = client.post(
        f"/api/v1/projects/{project_id}/uploads",
        headers=headers,
        json={
            "file_name": "large.pdf",
            "evidence_type": "result",
            "total_bytes": len(data),
            "expected_sha256": digest,
            "chunk_size": 256 * 1024,
        },
    )
    assert started.status_code == 201, started.text
    upload_id = started.json()["upload_id"]

    split = 256 * 1024
    first = client.put(
        f"/api/v1/uploads/{upload_id}",
        headers={**headers, "Content-Range": f"bytes 0-{split - 1}/{len(data)}"},
        content=data[:split],
    )
    assert first.status_code == 200, first.text
    resumed = client.get(f"/api/v1/uploads/{upload_id}", headers=headers)
    assert resumed.status_code == 200
    assert resumed.json()["next_offset"] == split

    offset = split
    while offset < len(data):
        end = min(len(data), offset + split) - 1
        response = client.put(
            f"/api/v1/uploads/{upload_id}",
            headers={**headers, "Content-Range": f"bytes {offset}-{end}/{len(data)}"},
            content=data[offset : end + 1],
        )
        assert response.status_code == 200, response.text
        offset = end + 1

    completed = client.post(f"/api/v1/uploads/{upload_id}/complete", headers=headers)
    assert completed.status_code == 201, completed.text
    assert completed.json()["upload"]["status"] == "COMPLETED"
    evidence = completed.json()["evidence"]
    assert evidence["sha256"] == digest
    assert store.objects.read(evidence["object_id"]) == data
    assert not (store.upload_root / f"{upload_id}.part").exists()
