# Rules MVP/Pilot evidence

The repository contains the executable gate, not fabricated approval or field
evidence. Store the real evidence manifest outside the source tree when it
contains organization names, document hashes, expert identities, or sensitive
operational details. The checked-in contracts are
`schemas/pilot-evidence-v1.schema.json` and
`schemas/pilot-metrics-v1.schema.json`.

## 1. Independent labels and metrics

Create a JSON array (or `{ "records": [...] }`) with one record per
`control × evidence bundle` case:

```json
{
  "case_id": "bundle-001-control-1.1.1",
  "control_id": "1.1.1",
  "expert_a": "PARTIAL",
  "expert_b": "PARTIAL",
  "gold": {"verdict": "PARTIAL", "evidence_spans": ["ev-001#p3"]},
  "system": {
    "verdict": "PARTIAL",
    "evidence_spans": ["ev-001#p3"],
    "manual_review_required": false
  },
  "gold_missing_elements": ["remediation_record"],
  "system_missing_elements": ["remediation_record"],
  "baseline_seconds": 900,
  "system_seconds": 540,
  "parse_success": true,
  "locator_valid": true,
  "critical_silent_omissions": 0,
  "review_override": false,
  "external_egress_attempts": 0
}
```

`gold` must be the adjudicated label; an expert label is not silently used as
gold when the two experts disagree. `expert_a` and `expert_b` are retained for
Cohen's kappa. The metric command is deterministic and offline:

```bash
uv run python scripts/pilot_metrics.py labels.json --output metrics.json
```

It calculates kappa, raw agreement, macro-F1, dangerous false-compliant rate,
EvidenceLink precision/recall, missing-evidence recall, manual-review rate,
explicit reviewer override rate, parser M-01~M-03 fields, external egress
attempts, and as-is/to-be time reduction. `review_override` records an actual
review decision that changed the system proposal; it is not inferred from a
system-versus-gold disagreement. Both optional fields must be present for every
record when supplied, otherwise the corresponding Pilot gate is `UNMEASURED`.

## 2. Release evidence manifest

먼저 기관이 작성한 측정값·승인 상태 JSON과 실제 파일을 unsigned manifest로
묶을 수 있다. 이 명령은 파일 내용이나 승인 사실을 만들지 않고, 증적 루트 밖의
경로·symlink를 거부하며 각 파일의 SHA-256만 계산한다. `metadata.json`은 아래
manifest 예시의 `materials`부터 `uat`까지를 기관 값으로 작성한다.

```bash
uv run python scripts/prepare_pilot_evidence.py \
  --stage rules-mvp \
  --evidence-root /rehearsal/evidence \
  --metadata /rehearsal/metadata.json \
  --artifact rights_ledger=rights-ledger.json \
  --artifact document_consent=consent-register.json \
  --artifact expert_labels=expert-labels.json \
  --artifact parser_benchmark=parser-benchmark.json \
  --artifact metrics=metrics.json \
  --output /rehearsal/evidence.json
```

Pilot은 위 명령에 `--stage pilot`을 지정하고 `security_test`·`offline_test`·
`recovery_test`·`uat_test` 파일도 추가한다. 생성된 manifest는 아직 서명되지
않았으므로 다음 명령으로 별도 키를 사용해 서명한다.

Use the following keys. Values must point to evidence held by the institution;
`true` is not a substitute for a signed report, hash, or test artifact.

```json
{
  "materials": {
    "approved_non_drm_documents": 30,
    "evidence_bundles": 5,
    "rights_ledger_verified": true,
    "manual_baseline_procedure_verified": true
  },
  "experts": {
    "independent_experts": 2,
    "double_labeling_complete": true,
    "conflict_of_interest_checked": true
  },
  "parser": {
    "fixture_parse_gate_passed": true,
    "critical_silent_omission_zero": true,
    "locator_replay_100_percent": true,
    "resource_limits_verified": true
  },
  "security": {
    "av_fail_closed_verified": true,
    "parser_egress_blocked_verified": true,
    "acl_security_suite_passed": true,
    "supply_chain_gate_passed": true
  },
  "offline": {
    "windows_x86_64_installer_smoke_passed": true,
    "air_gapped_install_update_rollback_passed": true,
    "linux_bundle_gate_passed": true
  },
  "recovery": {
    "restore_verified": true,
    "audit_chain_verified": true,
    "rpo_hours": 24,
    "rto_hours": 8
  },
  "uat": {
    "organizations": 3,
    "e2e_scenarios_passed": true,
    "user_training_completed": true
  }
}
```

The release command runs in strict mode. In addition to the values above, the
manifest must contain `evidence_artifacts`: relative paths, SHA-256 digests,
and one of the required kinds (`rights_ledger`, `document_consent`,
`expert_labels`, `parser_benchmark`, `metrics`, plus the Pilot operational
kinds). The root must not contain symlinked artifacts, and the manifest itself
must carry an Ed25519 signature. Strict verification does not trust the public
key embedded in that manifest by itself. Provision the approved key maps in
the execution environment:

```bash
export KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON='{"criteria-key-01":"<base64 raw public key>"}'
export KSECPROOF_TRUSTED_EVIDENCE_KEYS_JSON='{"evidence-key-01":"<base64 raw public key>"}'
```

Strict mode also validates artifact contents; a matching SHA-256 alone is not
enough. Generate `expert_labels` with the record contract above and generate
`metrics` with `scripts/pilot_metrics.py`. The verifier recomputes metrics from
the signed `expert_labels` artifact and requires the result to exactly match
both the metrics artifact and the file supplied through `--metrics`.
`parser_benchmark` must be the
JSON output of `scripts/benchmark_parsers.py` for an operator-supplied,
45-file corpus with composition HWP 12 / HWPX 12 / PDF 12 / malicious 9;
all required parser gates and `overall` must be `PASS`. Synthetic benchmark
fixtures are rejected. Each per-file record must contain `path`,
`expected_type`, `state`, and `duration_ms`.
The 45 `path` values must be non-empty and unique; `state` must be a non-empty
string and `duration_ms` must be a finite non-negative number.
For every supported HWP/HWPX/PDF record, `expected` must additionally retain a
relative `source_path`, a 64-character `source_bytes_sha256`, and a
`source_manifest_sha256` consistent across that format. This proves the result
came from the reviewed source corpus rather than a hand-written PASS report;
the source files and manifests remain institution-owned evidence.

Pilot operational artifacts (`security_test`, `offline_test`,
`recovery_test`, `uat_test`) use this minimum content contract:

```json
{
  "format": "ksecproof-evidence-gate-v1",
  "kind": "recovery_test",
  "status": "PASS",
  "checks": {"restore": true, "audit_chain": true, "rpo": true, "rto": true},
  "details": {"rpo_hours": 24, "rto_hours": 8}
}
```

Security requires AV fail-closed, parser egress blocking, ACL/security,
and supply-chain checks. Offline requires Windows installer smoke, air-gapped
install/update/rollback, and Linux bundle checks. Recovery must prove RPO ≤ 24
hours and RTO ≤ 8 hours. UAT must contain `e2e_scenarios` and `user_training`
checks and cover at least three organizations. Human rights and consent
artifacts remain institution-owned source evidence; the verifier checks their
path, digest, and signature but does not invent or reinterpret those records.

Then sign the evidence manifest with:

```bash
uv run python scripts/sign_pilot_evidence.py evidence.json \
  --key evidence-ed25519.key --key-id pilot-evidence-01 \
  --output signed-evidence.json
```

Run the gate against institution-approved `APPROVED` and signed replacement
packs. The bundled NIS/ISMS-P Technical Alpha packs intentionally fail this
gate because their approval scope is `TECHNICAL_ALPHA_ONLY`:

```bash
uv run python scripts/pilot_readiness.py \
  --stage rules-mvp \
  --evidence /rehearsal/pilot-evidence.json \
  --evidence-root /rehearsal/evidence \
  --metrics /rehearsal/metrics.json \
  --pack /rehearsal/criteria-packs/nis/manifest.json \
  --pack /rehearsal/criteria-packs/isms-p/manifest.json \
  --output /rehearsal/rules-mvp-readiness.json
```

Use `--stage pilot` only after the Rules MVP gate passes. Missing evidence is
`UNMEASURED`; an explicit failed test, expired approval, or threshold breach is
`FAIL`. Neither status can be reported as compliance.
