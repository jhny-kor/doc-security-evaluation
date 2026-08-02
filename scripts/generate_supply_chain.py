#!/usr/bin/env python3
"""Generate offline SBOM and license metadata from the installed Python environment."""

from __future__ import annotations

import argparse
import json
import platform
from importlib import metadata
from pathlib import Path


def distributions() -> list[metadata.Distribution]:
    return sorted(metadata.distributions(), key=lambda item: item.metadata.get("Name", "").lower())


def components() -> list[dict[str, str]]:
    result = []
    for distribution in distributions():
        name = distribution.metadata.get("Name")
        version = distribution.version
        if not name:
            continue
        result.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name.lower().replace(' ', '-')}@{version}",
                "license": distribution.metadata.get("License", "UNKNOWN") or "UNKNOWN",
            }
        )
    return result


def write_outputs(output: Path) -> dict[str, str]:
    output.mkdir(parents=True, exist_ok=True)
    items = components()
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"tools": [{"vendor": "K-SecProof", "name": "generate_supply_chain"}]},
        "components": items,
    }
    (output / "SBOM.cdx.json").write_text(
        json.dumps(sbom, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    licenses = {
        "format": "ksecproof-license-report-v1",
        "builder_machine": platform.machine(),
        "packages": [
            {"name": item["name"], "version": item["version"], "license": item["license"]}
            for item in items
        ],
        "unknown_license_count": sum(item["license"] == "UNKNOWN" for item in items),
    }
    (output / "licenses.json").write_text(
        json.dumps(licenses, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {"sbom": str(output / "SBOM.cdx.json"), "licenses": str(output / "licenses.json")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(write_outputs(args.output), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
