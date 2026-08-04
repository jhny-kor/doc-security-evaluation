# Parser benchmark

`benchmark_parsers.py` is the Technical Alpha benchmark entry point. It reads a
corpus directory, optionally applies a JSON manifest, runs the current
`ParserRegistry`, and writes JSON to stdout (or `--output`). Each file records
its expected HWP/HWPX/PDF/malicious classification, parse state, warning codes,
canonical-hash repeatability across three parses, locator coverage, and
duration.

```bash
uv run python scripts/benchmark_parsers.py CORPUS [--manifest MANIFEST.json] [--output result.json]
```

For a reproducible Technical Alpha-only rehearsal, generate the checked-in
fixture shape locally and run the same gate:

```bash
uv run python scripts/generate_benchmark_corpus.py --output dist/technical-alpha-corpus
uv run python scripts/benchmark_parsers.py \
  dist/technical-alpha-corpus \
  --manifest dist/technical-alpha-corpus/manifest.json \
  --output dist/technical-alpha-corpus/result.json
```

This corpus contains synthetic HWP 5.x, HWPX, text-PDF, and malformed inputs.
Its PASS proves the parser contract and gate wiring only; it is not evidence
for Rules MVP accuracy on institution documents.

The current local Technical Alpha rehearsal passes all 45 records: the exact
12/12/12/9 composition, supported-file parse gate, critical-text recall,
table-cell F1, locator replay, three-run canonical hashes, malicious-input
warnings, and the 120-second limit. A separate local rehearsal also executes
the pinned `rhwp-python 0.8.1` and `kordoc 4.5.0` shadow adapters against the
same synthetic corpus and passes the cross-parser command path. The result is
still Technical Alpha evidence: the checked-in parser lock remains
`PENDING_0B_BENCHMARK` until an approved real corpus, independent license/NOTICE
review, SBOM, vulnerability scan, and admission manifest are supplied.

Continuous integration repeats the pinned shadow rehearsal on x86_64 Ubuntu.
It verifies the wheel/npm hashes before execution and uploads the JSON result;
this catches adapter drift without treating synthetic fixtures as Rules MVP
accuracy evidence.

For the Rules MVP 0B gate, use a human-curated manifest and an approved source
directory for each supported format. The manifest must contain exactly 12
entries, relative non-symlink paths, and non-empty `critical_anchors`; add
`table_cells` when a table golden is available. The generator copies bytes into
the benchmark directory and records the source manifest/file hashes:

```bash
uv run python scripts/generate_benchmark_corpus.py \
  --output /rehearsal/parser-corpus \
  --hwp-source-dir /approved-corpus/hwp \
  --hwp-manifest /approved-corpus/hwp-manifest.json \
  --hwpx-source-dir /approved-corpus/hwpx \
  --hwpx-manifest /approved-corpus/hwpx-manifest.json \
  --pdf-source-dir /approved-corpus/pdf \
  --pdf-manifest /approved-corpus/pdf-manifest.json
uv run python scripts/benchmark_parsers.py \
  /rehearsal/parser-corpus \
  --manifest /rehearsal/parser-corpus/manifest.json \
  --output /rehearsal/0b-benchmark.json
```

Each per-format manifest is either a JSON array or an object with `files`:

```json
{
  "files": [
    {
      "path": "approved-001.hwp",
      "critical_anchors": ["문서 제목", "시행일"],
      "table_cells": ["승인", "완료"]
    }
  ]
}
```

The 12-entry count is enforced separately for HWP, HWPX, and PDF. The source
directory and manifest must be supplied together; absolute paths, traversal,
symlinks, missing files, and missing golden anchors are rejected.

The synthetic HWP writer is intentionally retained for parser-contract tests;
it is not a substitute for valid HWP 5.x files accepted by the pinned shadow
parser. An operator-supplied corpus is therefore required for 0B admission.

The manifest may be a JSON list or `{"files": [...]}`. Each entry requires
`path`; use `expected_type` (or `type`) with `hwp`, `hwpx`, `pdf`, or
`malicious`. Optional fields such as `expected_state` and
`expected_locator_count` are preserved in the per-file result for later
conformance checks.

## Release gates

The benchmark target is exactly 45 files. A successful run must contain the
exact composition (12 HWP, 12 HWPX, 12 text PDF, and 9 malicious/corrupt
inputs). Every gate is `PASS`; `UNMEASURED` or `FAIL` is a release stop.

- `corpus_45_files`: `PASS` only for exactly 45 files. Fewer files are
  `UNMEASURED`; extra files are `FAIL`.
- `corpus_composition`: `PASS` only for the exact 12/12/12/9 composition.

- `corpus_size_2gb`: `PASS` at or below 2 GB (`2,000,000,000` bytes).
- `run_time_120s`: `PASS` only for a complete corpus finished within 120 s;
  a missing 45-file corpus is `UNMEASURED`.
- `parse_failures`: `PASS` only for a complete corpus with no failed records;
  a missing 45-file corpus is `UNMEASURED`.
- `canonical_hash_3x`: `PASS` only when every supported record has the same
  canonical hash over three parses.
- `locator_reverse_resolution`: `PASS` only when every supported block
  locator resolves back to the source.
- `critical_text_recall`: `PASS` only at 100% recall for every supplied
  `critical_anchors` golden reference.
- `table_cell_f1`: `PASS` only at HWP/HWPX >= .98 and PDF >= .95 for every
  supplied table golden reference.
- `malicious_warning_coverage`: every malicious/corrupt input must fail
  closed or emit a parser warning.
- `p95_duration`: `PASS` only when the observed run P95 is at or below 120 s;
  the JSON always includes observed per-file and run P95 values.

The command exits `0` for `PASS`, `1` for `FAILED`, and `2` for
`UNMEASURED`. It is therefore safe to use directly as a CI or release gate.

No partial run is a release or accuracy claim. Missing corpus material is
reported explicitly as `UNMEASURED`; malformed or unsupported files are
reported per-file as `FAILED` and are not silently omitted.

Before enabling a parser worker, verify its local artifact against the lock:

```bash
uv run python scripts/verify_parser_lock.py \
  --artifact native-hwp5-ole=/release/olefile.whl \
  --artifact hwp-shadow-rhwp=/release/rhwp.whl \
  --artifact kordoc-pdf-shadow=/release/kordoc.tgz \
  --artifact pypdf-text-alpha=/release/pypdf.whl \
  --admission /release/parser-admission.json \
  --evidence license_notice=/release/license-notice.txt \
  --evidence sbom=/release/sbom.json \
  --evidence vulnerability_scan=/release/vulnerability-scan.json \
  --evidence benchmark_result=/release/0b-benchmark.json \
  --require-pinned
```

The current lock records immutable x86_64-Linux wheel/npm digests and the
shadow-parser source commits. `--require-pinned` returns `FAILED` unless every
locked artifact is supplied with the exact digest and a reviewed admission
manifest supplies matching source commits, license/NOTICE, SBOM,
vulnerability-scan, and benchmark-result hashes. The admission manifest has
this shape (the files are intentionally kept outside the repository):

```json
{
  "format": "ksecproof-parser-admission-v1",
  "source_commits": {
    "hwp-shadow-rhwp": "<exact locked commit>",
    "kordoc-pdf-shadow": "<exact locked commit>"
  },
  "container_digests": {
    "hwp-shadow-rhwp": "sha256:<immutable image digest>"
  },
  "evidence": {
    "license_notice": {"status": "PASS", "sha256": "<file sha256>"},
    "sbom": {"status": "PASS", "sha256": "<file sha256>"},
    "vulnerability_scan": {"status": "PASS", "sha256": "<file sha256>"},
    "benchmark_result": {"status": "PASS", "sha256": "<file sha256>"}
  }
}
```

The verifier parses the benchmark result and rejects a result that is not
fully `PASS`, or that contains `SHADOW_PARSER_UNAVAILABLE`,
`SHADOW_PARSER_FAILED`, or `PARSER_OUTPUT_DIVERGENCE`. Therefore the current
Technical Alpha run with no shadow command cannot become a Rules MVP PASS by
hashing the synthetic result. The lock remains `PENDING_0B_BENCHMARK` until
the real 0B corpus, shadow adapters, and independent license/NOTICE review
are completed; this command never changes the lock status.

Admission also checks evidence content: the license notice must name every
locked parser package, the SBOM must contain each locked package and version,
and the vulnerability report must be JSON with `PASS`/`CLEAN`/`OK`, a complete
`scanned_adapters` list, and a findings list. A hash of an empty or placeholder
file is not admission evidence.

The pinned sidecar commands are:

```bash
KSECPROOF_RHWP_SHADOW_COMMAND="/opt/ksecproof/venv/bin/python /opt/ksecproof/scripts/rhwp_shadow.py"
KSECPROOF_KORDOC_PDF_SHADOW_COMMAND="/usr/bin/node /opt/ksecproof/scripts/kordoc_shadow.mjs"
KSECPROOF_KORDOC_PACKAGE=/opt/kordoc-4.5.0
# x86_64 Linux only, when the pinned rhwp wheel needs the bundled freetype ABI:
KSECPROOF_SHADOW_LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libfreetype.so.6
```

The command prefix must use absolute paths because the application runs each
shadow parser from a temporary isolated working directory.

`rhwp_shadow.py` maps rhwp-python's `HwpDocument` IR and
`kordoc_shadow.mjs` maps kordoc's `ParseResult` to DocumentIR 1.1. They are
optional administrator-supplied commands; the application never imports or
executes either package through a shell. The real 45-file/0B benchmark still
must be run with the pinned artifacts before Rules MVP promotion.
