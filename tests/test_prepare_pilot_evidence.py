import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _metadata(path: Path) -> None:
    payload = {
        name: {}
        for name in ("materials", "experts", "parser", "security", "offline", "recovery", "uat")
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_prepare_pilot_evidence_hashes_relative_artifacts(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    metadata = tmp_path / "metadata.json"
    _metadata(metadata)
    files = {}
    for kind in (
        "rights_ledger",
        "document_consent",
        "expert_labels",
        "parser_benchmark",
        "metrics",
    ):
        path = root / f"{kind}.json"
        path.write_text(kind, encoding="utf-8")
        files[kind] = path
    output = tmp_path / "unsigned.json"
    command = [
        sys.executable,
        "scripts/prepare_pilot_evidence.py",
        "--stage",
        "rules-mvp",
        "--evidence-root",
        str(root),
        "--metadata",
        str(metadata),
        "--output",
        str(output),
    ]
    for kind, path in files.items():
        command.extend(("--artifact", f"{kind}={path.name}"))
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["schema"] == "ksecproof-pilot-evidence-v1"
    assert "signature" not in manifest
    assert {item["kind"] for item in manifest["evidence_artifacts"]} == set(files)
    for item in manifest["evidence_artifacts"]:
        assert item["path"] == f"{item['kind']}.json"
        assert item["sha256"] == sha256(files[item["kind"]].read_bytes()).hexdigest()


def test_prepare_pilot_evidence_rejects_symlinked_artifact(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    target = root / "rights.json"
    target.write_text("rights", encoding="utf-8")
    link = root / "rights-link.json"
    try:
        link.symlink_to(target)
    except OSError:
        return
    metadata = tmp_path / "metadata.json"
    _metadata(metadata)
    result = subprocess.run(
        [
            sys.executable,
            "scripts/prepare_pilot_evidence.py",
            "--evidence-root",
            str(root),
            "--metadata",
            str(metadata),
            "--output",
            str(tmp_path / "unsigned.json"),
            "--artifact",
            "rights_ledger=rights-link.json",
            "--artifact",
            "document_consent=rights.json",
            "--artifact",
            "expert_labels=rights.json",
            "--artifact",
            "parser_benchmark=rights.json",
            "--artifact",
            "metrics=rights.json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "symlinked" in result.stderr
