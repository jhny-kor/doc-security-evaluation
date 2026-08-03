import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ksecproof.criteria_registry import sign_manifest
from ksecproof.evidence import verify_evidence_manifest


def _signed_evidence(root: Path) -> dict:
    kinds = [
        "rights_ledger",
        "document_consent",
        "expert_labels",
        "parser_benchmark",
        "metrics",
    ]
    artifacts = []
    for index, kind in enumerate(kinds):
        path = root / f"{kind}.json"
        path.write_text(json.dumps({"kind": kind}), encoding="utf-8")
        artifacts.append(
            {
                "artifact_id": f"artifact-{index}",
                "kind": kind,
                "path": path.name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    return sign_manifest(
        {"evidence_artifacts": artifacts}, Ed25519PrivateKey.generate(), key_id="test-evidence"
    )


def test_signed_evidence_artifacts_are_verified(tmp_path: Path) -> None:
    result = verify_evidence_manifest(_signed_evidence(tmp_path), root=tmp_path, stage="rules-mvp")

    assert result["status"] == "PASS"
    assert result["checked"] == 5


def test_tampered_evidence_is_rejected(tmp_path: Path) -> None:
    evidence = _signed_evidence(tmp_path)
    (tmp_path / "metrics.json").write_text("tampered", encoding="utf-8")

    result = verify_evidence_manifest(evidence, root=tmp_path, stage="rules-mvp")

    assert result["status"] == "FAIL"
    assert any("sha256 mismatch" in item for item in result["failures"])
