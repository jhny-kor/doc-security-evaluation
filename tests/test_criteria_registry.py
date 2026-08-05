from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ksecproof.criteria import load_criteria_pack
from ksecproof.criteria_registry import (
    CriteriaPackRegistry,
    CriteriaRegistryError,
    assess_pack,
    sign_manifest,
    verify_manifest_signature,
)
from ksecproof.service import KSecProofService, ServiceError
from ksecproof.storage import MemoryStore

ROOT = Path(__file__).resolve().parents[1]
PACK = json.loads(
    (ROOT / "criteria-packs/org.ksecproof.dev-document-control/manifest.json").read_text()
)


def _approved_pack() -> dict:
    pack = json.loads(json.dumps(PACK))
    pack.update(
        {
            "status": "APPROVED",
            "rights": {
                "basis": "original work",
                "owner": "owner",
                "approved_for_execution": True,
                "official_criteria_content": False,
                "source_register": [{"source_id": "internal-1", "title": "Original rules"}],
                "approval": {
                    "status": "APPROVED",
                    "approver": "reviewer",
                    "approved_at": "2026-08-02",
                },
            },
        }
    )
    return pack


def test_development_pack_is_valid_only_in_development() -> None:
    status = assess_pack(PACK, development=True)
    assert status.valid and status.activation_allowed
    assert not assess_pack(PACK).activation_allowed

    promoted = json.loads(json.dumps(PACK))
    promoted["status"] = "APPROVED"
    assert any(error.startswith("rights:") for error in assess_pack(promoted).errors)


def test_signature_is_over_canonical_manifest_and_tampering_fails() -> None:
    key = Ed25519PrivateKey.generate()
    signed = sign_manifest(_approved_pack(), key, key_id="test-key")
    assert verify_manifest_signature(signed, key.public_key())
    signed["rules"][0]["version"] = "9.9.9"
    assert not verify_manifest_signature(signed, key.public_key())


def test_service_criteria_workflow_blocks_submitter_self_approval(tmp_path: Path) -> None:
    manifest = json.loads(json.dumps(PACK))
    manifest.update(
        {
            "pack_id": "org.ksecproof.test.maker-checker",
            "version": "1.0.0",
            "status": "APPROVED",
            "rights": {
                "basis": "original work",
                "owner": "criteria-owner",
                "approved_for_execution": True,
                "official_criteria_content": False,
                "source_register": [
                    {"source_id": "internal-1", "title": "Original rules", "sha256": "0" * 64}
                ],
                "approval": {
                    "status": "APPROVED",
                    "approver": "checker",
                    "approved_at": "2026-08-03",
                    "scope": "RULES_MVP_AND_PILOT",
                },
            },
        }
    )
    signed = sign_manifest(manifest, Ed25519PrivateKey.generate(), key_id="criteria-key")
    service = KSecProofService(
        MemoryStore(object_root=tmp_path / "objects", require_encryption=False)
    )
    service.import_criteria_pack(signed, "maker", role="admin")
    service.submit_criteria_pack_review(
        signed["pack_id"], signed["version"], "maker", role="reviewer"
    )

    with pytest.raises(ServiceError) as exc_info:
        service.approve_criteria_pack(
            signed["pack_id"], signed["version"], "maker", role="reviewer"
        )
    assert exc_info.value.code == "CRITERIA_SELF_APPROVAL"
    assert (
        service.approve_criteria_pack(
            signed["pack_id"], signed["version"], "checker", role="reviewer"
        )["workflow_state"]
        == "APPROVED"
    )
    with pytest.raises(ServiceError) as reopen:
        service.submit_criteria_pack_review(
            signed["pack_id"], signed["version"], "reviewer", role="reviewer"
        )
    assert reopen.value.code == "CRITERIA_REVIEW_STATE_INVALID"


def test_invalid_optional_development_signature_still_blocks_activation() -> None:
    pack = json.loads(json.dumps(PACK))
    pack["signature"] = {"algorithm": "ed25519", "value": "bad"}
    status = assess_pack(pack, development=True)
    assert not status.valid
    assert not status.activation_allowed


def test_registry_rejects_missing_source_register_and_compatibility() -> None:
    pack = _approved_pack()
    pack["rights"]["source_register"] = []
    pack["compatibility"]["application"] = ">=9.0.0"
    status = assess_pack(pack)
    assert not status.valid
    assert any(error.startswith("rights:") for error in status.errors)
    assert any(error.startswith("compatibility:") for error in status.errors)


def test_registry_rejects_unbound_controls_and_incomplete_aggregation() -> None:
    pack = json.loads(json.dumps(PACK))
    pack["controls"][0]["rule_ids"] = []
    pack["aggregation"].pop("quality_error")
    status = assess_pack(pack, development=True)
    assert not status.valid
    assert any(error.startswith("controls:") for error in status.errors)
    assert any(error.startswith("aggregation:") for error in status.errors)


def test_registry_requires_all_six_rule_fixture_categories() -> None:
    pack = json.loads(json.dumps(PACK))
    pack["rules"][0]["tests"].pop("regression")
    status = assess_pack(pack, development=True)
    assert not status.valid
    assert any("tests.regression" in error for error in status.errors)


def test_registry_rejects_rule_fixture_ids_not_registered_at_pack_level() -> None:
    pack = json.loads(json.dumps(PACK))
    pack["rules"][0]["tests"]["positive"] = ["fixture-not-registered"]

    status = assess_pack(pack, development=True)

    assert not status.valid
    assert any("unknown fixture 'fixture-not-registered'" in error for error in status.errors)


def test_registry_reports_non_string_fixture_ids_without_raising() -> None:
    pack = json.loads(json.dumps(PACK))
    pack["fixtures"]["positive"] = [{"id": "not-a-string"}]

    status = assess_pack(pack, development=True)

    assert not status.valid
    assert any("must contain non-empty strings" in error for error in status.errors)


def test_registry_status_and_activation_are_explicit() -> None:
    registry = CriteriaPackRegistry()
    pack = sign_manifest(_approved_pack(), Ed25519PrivateKey.generate(), key_id="test-key")
    registry.register(pack)
    assert registry.status(pack["pack_id"], pack["version"]).valid
    assert not registry.is_active(pack["pack_id"], pack["version"])
    registry.activate(pack["pack_id"], pack["version"])
    assert registry.is_active(pack["pack_id"], pack["version"])


def test_registry_allows_independent_framework_pack_activation() -> None:
    registry = CriteriaPackRegistry()
    first = _approved_pack()
    second = _approved_pack()
    second["pack_id"] = "org.ksecproof.second-track"
    for pack in (first, second):
        registry.register(sign_manifest(pack, Ed25519PrivateKey.generate(), key_id=pack["pack_id"]))
        registry.activate(pack["pack_id"], pack["version"])

    assert registry.is_active(first["pack_id"], first["version"])
    assert registry.is_active(second["pack_id"], second["version"])
    assert registry.active_keys == {
        f"{first['pack_id']}@{first['version']}",
        f"{second['pack_id']}@{second['version']}",
    }


def test_signed_pack_loads_with_structured_signature(tmp_path: Path, monkeypatch) -> None:
    key = Ed25519PrivateKey.generate()
    signed = sign_manifest(_approved_pack(), key, key_id="test-key")
    monkeypatch.setenv(
        "KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON",
        json.dumps(
            {
                "test-key": base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
            }
        ),
    )
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(signed), encoding="utf-8")
    assert load_criteria_pack(path, development=False).status == "APPROVED"


def test_strict_pack_verification_rejects_self_declared_key() -> None:
    signed = sign_manifest(_approved_pack(), Ed25519PrivateKey.generate(), key_id="untrusted")

    status = assess_pack(signed, development=False, require_trusted_signature=True)

    assert not status.activation_allowed
    assert any("trusted" in error for error in status.errors)


def test_strict_activation_rejects_self_declared_key() -> None:
    signed = sign_manifest(_approved_pack(), Ed25519PrivateKey.generate(), key_id="untrusted")
    registry = CriteriaPackRegistry()
    registry.register(signed)

    with pytest.raises(CriteriaRegistryError):
        registry.activate(
            signed["pack_id"],
            signed["version"],
            require_trusted_signature=True,
        )


def test_strict_activation_accepts_configured_trusted_key() -> None:
    key = Ed25519PrivateKey.generate()
    signed = sign_manifest(_approved_pack(), key, key_id="trusted")
    registry = CriteriaPackRegistry()
    registry.register(signed)

    result = registry.activate(
        signed["pack_id"],
        signed["version"],
        trusted_public_keys={"trusted": key.public_key()},
        require_trusted_signature=True,
    )

    assert result.activation_allowed
    assert registry.is_active(signed["pack_id"], signed["version"])


def test_official_approved_pack_requires_expert_rule_quality_profile() -> None:
    pack = _approved_pack()
    pack["rights"]["official_criteria_content"] = True
    pack["rights"]["source_register"][0]["sha256"] = "0" * 64

    status = assess_pack(pack)

    assert not status.valid
    assert any(error.startswith("rule_quality:") for error in status.errors)


def test_cli_requires_explicit_key_and_round_trips(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "private.key"
    public_path = tmp_path / "public.key"
    private_path.write_bytes(key.private_bytes_raw())
    public_path.write_bytes(key.public_key().public_bytes_raw())
    source = tmp_path / "manifest.json"
    signed = tmp_path / "signed.json"
    source.write_text(json.dumps(_approved_pack()), encoding="utf-8")
    command = [sys.executable, "scripts/criteria_pack.py"]
    missing_key = subprocess.run(command + ["verify", str(source)], cwd=ROOT, capture_output=True)
    assert missing_key.returncode == 2
    subprocess.run(
        command
        + [
            "sign",
            str(source),
            "--key",
            str(private_path),
            "--key-id",
            "test-key",
            "--output",
            str(signed),
        ],
        cwd=ROOT,
        check=True,
    )
    verified = subprocess.run(
        command + ["verify", str(signed), "--key", str(public_path)], cwd=ROOT, capture_output=True
    )
    assert verified.returncode == 0
    assert b"signature: VALID" in verified.stdout


def test_bundled_official_track_packs_are_executable_only_in_development() -> None:
    expected = {
        "org.ksecproof.nis-cybersecurity-2026": 100,
        "org.ksecproof.isms-p-latest": 101,
    }
    for pack_id, control_count in expected.items():
        path = ROOT / "criteria-packs" / pack_id / "manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        development = assess_pack(manifest, development=True)
        production = assess_pack(manifest, development=False)
        assert development.valid and development.activation_allowed
        assert not production.activation_allowed
        assert len(manifest["controls"]) == control_count
        assert len(manifest["rules"]) == control_count
        for rule in manifest["rules"]:
            assert set(rule["tests"]) == {
                "positive",
                "negative",
                "boundary",
                "ambiguous",
                "parser-warning",
                "regression",
            }
            assert all(rule["tests"][category] for category in rule["tests"])


@pytest.mark.parametrize("field", ["controls", "rules"])
def test_official_nis_kisa_content_is_rejected(field: str) -> None:
    pack = json.loads(json.dumps(PACK))
    pack[field][0]["name" if field == "controls" else "operator"] = "KISA official text"
    assert any("official NIS/KISA" in error for error in assess_pack(pack).errors)
