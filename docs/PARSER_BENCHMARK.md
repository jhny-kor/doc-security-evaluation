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

The manifest may be a JSON list or `{"files": [...]}`. Each entry requires
`path`; use `expected_type` (or `type`) with `hwp`, `hwpx`, `pdf`, or
`malicious`. Optional fields such as `expected_state` and
`expected_locator_count` are preserved in the per-file result for later
conformance checks.

## Approved gates

The benchmark target is exactly 45 files. The result reports these gates:

- `corpus_composition`: `MEASURED` only when the manifest classifies 12 HWP,
  12 HWPX, 12 text PDF, and 9 malicious/corrupt inputs; otherwise
  `UNMEASURED`.

- `corpus_45_files`: `MEASURED` only when at least 45 files are present;
  otherwise `UNMEASURED`.
- `corpus_size_2gb`: `FAILED` above 2 GB (`2,000,000,000` bytes).
- `run_time_120s`: `PASS` only for a complete corpus finished within 120 s;
  a missing 45-file corpus is `UNMEASURED`.
- `parse_failures`: `PASS` only for a complete corpus with no failed records;
  a missing 45-file corpus is `UNMEASURED`.
- `p95_duration`: `MEASURED` only for the complete corpus and otherwise
  `UNMEASURED`; the JSON always includes observed per-file and run P95 values.

No partial run is a release or accuracy claim. Missing corpus material is
reported explicitly as `UNMEASURED`; malformed or unsupported files are
reported per-file as `FAILED` and are not silently omitted.

Before enabling a parser worker, verify its local artifact against the lock:

```bash
uv run python scripts/verify_parser_lock.py \
  --artifact rhwp-bridge=/release/rhwp.whl \
  --artifact kordoc-pdf-shadow=/release/kordoc.tgz \
  --require-pinned
```

The current lock intentionally returns `UNMEASURED` until exact source commits
and artifact digests are approved; that is a release stop, not a successful
parser verification.
