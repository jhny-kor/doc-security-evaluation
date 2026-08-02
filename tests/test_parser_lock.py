from pathlib import Path

from scripts.verify_parser_lock import _digest, verify_lock


def test_parser_lock_reports_unmeasured_and_digest_mismatch(tmp_path: Path) -> None:
    artifact = tmp_path / "parser.whl"
    artifact.write_bytes(b"parser")
    lock = {
        "status": "UNPINNED_TECHNICAL_ALPHA",
        "candidates": [
            {"adapter_id": "pinned", "wheel_sha256": _digest(artifact)},
            {"adapter_id": "pending", "wheel_sha256": None},
        ],
    }
    result = verify_lock(lock, {"pinned": artifact}, require_pinned=True)
    assert result["overall"] == "UNMEASURED"
    assert result["results"][0]["status"] == "PASS"
    assert result["results"][1]["status"] == "UNMEASURED"
