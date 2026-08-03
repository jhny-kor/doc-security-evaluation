# K-SecProof release gates

| Gate | Technical Alpha in this checkout | Rules MVP / Pilot requirement |
|---|---|---|
| Stage 0A materials | `UNMEASURED` | 30+ approved non-DRM documents, rights ledger, 5–10 evidence bundles |
| Independent experts | `UNMEASURED` | Two independent security/ISMS-P experts and double labels |
| Criteria rights | Development-only pack, no official text | Rights basis, approval, signature, compatibility checks |
| Parser artifacts | Candidate lock, exact digest pending | rhwp/kordoc benchmark and immutable artifact pin |
| Supported formats | HWP bridge, HWPX XML alpha, text PDF alpha | 100% fixture parse, recall/F1/locator/silent-omission gates |
| Security boundary | Magic/ZIP/XML limits, encrypted UUID object keys, CSRF/auth, rootless parser profile | 기관 ClamAV/AV fail-closed, pinned OCI/egress proof |
| Reports | JSON/HTML/PDF snapshot, hash and Ed25519 signature; Windows EXE uses the Technical Alpha PDF fallback unless Chromium is configured | Pinned Chromium + Noto Sans KR on x86_64 Linux |
| Persistence | PostgreSQL runtime snapshot/queue and Windows SQLite restart-recovery smoke-tested locally | 기관 PostgreSQL roles, backup/restore, RPO/RTO rehearsal |
| Accuracy/time | M-01~M-11 `UNMEASURED` | kappa ≥0.7, then accuracy/false-compliant/time gates |

No clean result is evidence of full compliance when parser, criteria, corpus, or expert coverage is partial.
