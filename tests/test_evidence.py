import hashlib
import json
from base64 import b64decode
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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


def test_strict_evidence_verification_requires_a_trusted_key(tmp_path: Path) -> None:
    evidence = _signed_evidence(tmp_path)

    untrusted = verify_evidence_manifest(
        evidence,
        root=tmp_path,
        stage="rules-mvp",
        require_trusted_signature=True,
    )
    trusted = verify_evidence_manifest(
        evidence,
        root=tmp_path,
        stage="rules-mvp",
        trusted_public_keys={"test-evidence": _public_key(evidence)},
        require_trusted_signature=True,
    )

    assert untrusted["status"] == "FAIL"
    assert trusted["status"] == "PASS"


def test_symlinked_artifact_inside_root_is_rejected(tmp_path: Path) -> None:
    evidence = _signed_evidence(tmp_path)
    target = tmp_path / "metrics.json"
    link = tmp_path / "metrics-link.json"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink is unavailable: {exc}")
    for artifact in evidence["evidence_artifacts"]:
        if artifact["kind"] == "metrics":
            artifact["path"] = link.name
    evidence = sign_manifest(
        {key: value for key, value in evidence.items() if key != "signature"},
        Ed25519PrivateKey.generate(),
        key_id="symlink-test",
    )

    result = verify_evidence_manifest(evidence, root=tmp_path, stage="rules-mvp")

    assert result["status"] == "FAIL"
    assert any("symlinked" in item for item in result["failures"])


def test_path_traversal_artifact_is_rejected_even_when_it_resolves_inside_root(
    tmp_path: Path,
) -> None:
    evidence = _signed_evidence(tmp_path)
    for artifact in evidence["evidence_artifacts"]:
        if artifact["kind"] == "metrics":
            artifact["path"] = "sub/../metrics.json"
    evidence = sign_manifest(
        {key: value for key, value in evidence.items() if key != "signature"},
        Ed25519PrivateKey.generate(),
        key_id="traversal-test",
    )

    result = verify_evidence_manifest(evidence, root=tmp_path, stage="rules-mvp")

    assert result["status"] == "FAIL"
    assert any("relative and normalized" in item for item in result["failures"])


def _public_key(evidence: dict):
    return Ed25519PublicKey.from_public_bytes(
        b64decode(evidence["signature"]["public_key"], validate=True)
    )
