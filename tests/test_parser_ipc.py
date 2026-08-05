from __future__ import annotations

import base64
import os
import stat
import threading
import time
from uuid import uuid4

from ksecproof.canonical import sha256_bytes
from ksecproof.parser_ipc import _directories, process_one, submit_parse
from ksecproof.storage import ObjectStore

from .helpers import hwpx_bytes


def test_isolated_parser_queue_round_trip(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(
        "KSECPROOF_OBJECT_KEY_B64",
        base64.b64encode(b"0123456789abcdef0123456789abcdef").decode(),
    )
    object_root = tmp_path / "objects"
    queue_root = tmp_path / "queue"
    store = ObjectStore(object_root, require_encryption=True)
    object_id = store.put(hwpx_bytes("queue input"))
    evidence_version_id = uuid4()

    def worker() -> None:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if process_one(queue_root, object_root):
                return
            time.sleep(0.01)

    thread = threading.Thread(target=worker)
    thread.start()
    artifact = submit_parse(
        queue_root,
        object_id=object_id,
        evidence_version_id=evidence_version_id,
        file_name="queue.hwpx",
        expected_sha256=sha256_bytes(hwpx_bytes("queue input")),
        timeout_seconds=2,
    )
    thread.join(timeout=2)

    assert artifact.state.value == "PARSED"
    assert artifact.evidence_version_id == evidence_version_id


def test_parser_queue_directories_are_private(tmp_path) -> None:
    root = tmp_path / "queue"
    directories = _directories(root)
    if os.name != "nt":
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in directories)
