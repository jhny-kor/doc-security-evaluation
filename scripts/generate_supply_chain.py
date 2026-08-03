#!/usr/bin/env python3
"""Generate offline SBOM and license metadata from the installed Python environment."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
from importlib import metadata
from pathlib import Path


def distributions() -> list[metadata.Distribution]:
    return sorted(metadata.distributions(), key=lambda item: item.metadata.get("Name", "").lower())


def _license(distribution: metadata.Distribution) -> str:
    expression = str(distribution.metadata.get("License-Expression", "") or "").strip()
    if expression:
        return expression
    declared = str(distribution.metadata.get("License", "") or "").strip()
    classifiers = {
        str(value).rsplit("::", 1)[-1].strip()
        for value in distribution.metadata.get_all("Classifier", [])
        if str(value).startswith("License ::")
    }
    classifier_map = {
        "Apache Software License": "Apache-2.0",
        "Apache Software License (Apache 2.0)": "Apache-2.0",
        "BSD License": "BSD-3-Clause",
        "MIT License": "MIT",
        "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
        "Python Software Foundation License": "Python-2.0",
        "ISC License (ISCL)": "ISC",
        "The Unlicense (Unlicense)": "Unlicense",
    }
    for classifier, license_id in classifier_map.items():
        if classifier in classifiers:
            return license_id
    normalized = declared.casefold().replace(" ", "")
    direct_map = {
        "mit": "MIT",
        "mitlicense": "MIT",
        "apache-2.0": "Apache-2.0",
        "apache2": "Apache-2.0",
        "mpl-2.0": "MPL-2.0",
        "pythonsoftwarefoundationlicense": "Python-2.0",
        "psfl": "Python-2.0",
        "bsd-3-clause": "BSD-3-Clause",
        "bsd": "BSD-3-Clause",
        "bsd3-clause": "BSD-3-Clause",
        "isc": "ISC",
        "unlicense": "Unlicense",
    }
    return direct_map.get(normalized, declared or "UNKNOWN")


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
                "license": _license(distribution),
            }
        )
    return result


def _spdx(items: list[dict[str, str]]) -> dict[str, object]:
    package_rows = []
    for index, item in enumerate(items, start=1):
        license_id = item["license"]
        expression = license_id if license_id != "UNKNOWN" else "NOASSERTION"
        package_rows.append(
            {
                "SPDXID": f"SPDXRef-Package-{index}",
                "name": item["name"],
                "versionInfo": item["version"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": expression,
                "licenseDeclared": expression,
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": item["purl"],
                    }
                ],
            }
        )
    fingerprint = hashlib.sha256(
        json.dumps(package_rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "K-SecProof Python environment",
        "documentNamespace": f"https://ksecproof.local/spdx/{fingerprint}",
        "creationInfo": {
            "created": "1970-01-01T00:00:00Z",
            "creators": ["Tool: K-SecProof generate_supply_chain"],
        },
        "packages": package_rows,
    }


def _notices(items: list[dict[str, str]]) -> str:
    lines = [
        "# K-SecProof third-party notices",
        "",
        "이 파일은 오프라인 배포에 포함된 Python 배포판의 결정적 라이선스 목록입니다.",
        "라이선스 원문·저작권·기관 배포권의 법무 검토를 대체하지 않으며,",
        "`UNKNOWN`은 릴리스 차단 상태입니다.",
        "",
    ]
    for item in items:
        lines.extend(
            [
                f"## {item['name']} {item['version']}",
                f"- License: `{item['license']}`",
                f"- Package URL: `{item['purl']}`",
                "- License text: distribution metadata or the approved release notice bundle",
                "",
            ]
        )
    return "\n".join(lines)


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
    (output / "SBOM.spdx.json").write_text(
        json.dumps(_spdx(items), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output / "THIRD_PARTY_NOTICES.md").write_text(_notices(items), encoding="utf-8")
    return {
        "sbom": str(output / "SBOM.cdx.json"),
        "spdx": str(output / "SBOM.spdx.json"),
        "licenses": str(output / "licenses.json"),
        "notices": str(output / "THIRD_PARTY_NOTICES.md"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(write_outputs(args.output), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
