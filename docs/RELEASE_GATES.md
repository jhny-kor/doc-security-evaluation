# K-SecProof release gates

| Gate | Technical Alpha in this checkout | Rules MVP / Pilot requirement |
|---|---|---|
| Stage 0A materials | `UNMEASURED` | 30+ approved non-DRM documents, rights ledger, 5–10 evidence bundles |
| Independent experts | `UNMEASURED` | Two independent security/ISMS-P experts and double labels |
| Criteria rights | Development-only pack, no official text | Rights basis, approval, signature, compatibility checks |
| Parser artifacts | Synthetic 45-file gate passes locally; HWP shadow cross-check passes, but the operator corpus, PDF shadow, and artifact admission remain pending | rhwp/kordoc benchmark, license/NOTICE review, and immutable artifact admission |
| Supported formats | Native HWP 5.x, HWPX XML alpha, text PDF alpha | 100% fixture parse, recall/F1/locator/silent-omission gates |
| Criteria execution | 10 built-in rules plus 100 NIS/101 ISMS-P draft mappings; six fixture categories execute locally | Institution-approved rule semantics and independently labelled real documents |
| Security boundary | Magic/ZIP/XML limits, encrypted UUID object keys, CSRF/auth, rootless parser profile | 기관 ClamAV/AV fail-closed, pinned OCI/egress proof |
| Supply chain/offline bundle | SBOM CycloneDX·SPDX, license inventory, deterministic NOTICE, bundle checker | x86_64 Linux bundle with parser artifacts, OCI digest/signature, AV/font, backup/restore evidence, vulnerability/SAST/secret reports |
| Reports | JSON/HTML/PDF snapshot, hash and Ed25519 signature; Windows EXE uses the Technical Alpha PDF fallback unless Chromium is configured | Pinned Chromium and Noto Sans KR file, both SHA-256 pinned through `KSECPROOF_CHROMIUM_SHA256` and `KSECPROOF_FONT_SHA256` |
| Persistence | PostgreSQL runtime snapshot/queue plus normalized reporting projection, privilege verifier, and Windows SQLite restart-recovery smoke-tested locally | 기관 PostgreSQL roles, backup/restore, RPO/RTO rehearsal; project retention policy required before Rules MVP/Pilot execution |
| Accuracy/time/security | M-01~M-12 `UNMEASURED` | kappa ≥0.7, accuracy/false-compliant/time, reviewer override, and zero-egress gates |

The executable readiness check is:

```bash
uv run python scripts/pilot_metrics.py /rehearsal/labels.json --output /rehearsal/metrics.json
uv run python scripts/pilot_readiness.py --stage rules-mvp \
  --evidence /rehearsal/pilot-evidence.json \
  --metrics /rehearsal/metrics.json \
  --pack /rehearsal/criteria-packs/nis/manifest.json \
  --pack /rehearsal/criteria-packs/isms-p/manifest.json
```

The command fails closed when a pack is not signed and `APPROVED`, the approval
scope is only `TECHNICAL_ALPHA_ONLY`, evidence is missing, or a threshold is
breached. `--stage pilot` adds security, offline, recovery, and three-organization
UAT gates. See [PILOT_EVIDENCE.md](PILOT_EVIDENCE.md) for the evidence contract.

No clean result is evidence of full compliance when parser, criteria, corpus, or expert coverage is partial.

The local 45-file result is a Technical Alpha measurement only. It does not
replace the approved institution corpus, exact x86_64 artifact files, or the
reviewed admission manifest required to move `docs/parser-lock.json` out of
`PENDING_0B_BENCHMARK`.
