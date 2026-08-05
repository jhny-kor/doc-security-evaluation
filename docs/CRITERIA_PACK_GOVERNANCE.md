# Criteria-pack governance

`src/ksecproof/criteria_registry.py` is the admission boundary for a
CriteriaPack. It signs only the canonical JSON manifest with Ed25519; the
`signature` object itself is excluded from the signed bytes. Verification also
checks the recorded manifest SHA-256, so changing any manifest field fails
closed.

Admission requires:

- a rights basis, owner, execution approval, and (for non-development packs) a
  non-empty source register;
- maker-checker approval for `DRAFT` and `APPROVED` packs;
- a valid Ed25519 signature for every non-development pack;
- verification against an administrator-provisioned trusted key map in strict
  Rules MVP/Pilot and production mode; the embedded public key is metadata,
  not a trust root;
- application, DocumentIR, and Python compatibility ranges matching the
  running versions; and
- source-register hashes for source-derived NIS/KISA content. Such packs may be
  `DRAFT` only for Technical Alpha development; production activation still
  requires an institution-approved `APPROVED` pack.

The checked-in `org.ksecproof.dev-document-control` pack is synthetic,
unsigned, and intentionally usable only with status `DEVELOPMENT_ONLY`. The
registry may activate it only when the caller explicitly supplies
`development=True`; it cannot be promoted implicitly.

The checked-in NIS 2026 and ISMS-P packs are source-derived DRAFTs with an
embedded Technical Alpha integrity signature. That signature is not a trusted
production approval: the packs register 100 and 101 criteria so parser, rule,
UI, and report flows are testable, but their `TECHNICAL_ALPHA_ONLY` approval
scope prevents a production compliance claim.

Rules MVP/Pilot promotion is checked by `src/ksecproof/readiness.py`. It accepts
only a signed `APPROVED` replacement pack whose approval scope covers the
requested stage, and separately requires the institution's rights ledger,
independent labels, parser/security/offline evidence, and measured metrics.
For official NIS/KISA packs it also requires a signed expert rule-quality
profile: every rule must be reviewed, use `FULL_REQUIREMENTS` semantic
coverage, and carry a review ID. A source-derived name/keyword mapping cannot
be promoted by changing only `status` or `approval.scope`.

The application registry persists each immutable `pack_id@version` and its
workflow state in SQLite or PostgreSQL. The normal transitions are
`REGISTERED → IN_REVIEW → APPROVED → ACTIVE → RETIRED`; governance may also
move a pack to `REVOKED` or `ARCHIVED`, and both states block execution and
reactivation. Each pack has its own active flag, so the common quality, NIS, and
ISMS-P tracks can be active at the same time. Retirement and later terminal
states preserve historical reproducibility. The API exposes
registration, validation, review, approval, activation, retirement, revocation,
archival, and version-diff endpoints under `/api/v1/criteria-packs`.

Every registered rule must provide non-empty `positive`, `negative`,
`boundary`, `ambiguous`, `parser-warning`, and `regression` fixture IDs. The
IDs must also resolve to the matching top-level `fixtures` list so a rule
cannot reference an unregistered test case. The
offline fixture runner executes all six categories for both the ten built-in
document-quality rules and document-evidence rules:

```sh
uv run python scripts/test_criteria_packs.py \
  criteria-packs/org.ksecproof.dev-document-control/manifest.json \
  criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json \
  criteria-packs/org.ksecproof.isms-p-latest/manifest.json
```

## CLI

The CLI never reads a signing key from an environment variable. Supply a raw
32-byte key, base64-encoded key, or PEM key explicitly:

```sh
python scripts/criteria_pack.py sign manifest.json \
  --key private-ed25519.key --key-id criteria-key-01 --output signed.json
python scripts/criteria_pack.py verify signed.json --key public-ed25519.key
```

공식 ISMS-P 자료를 갱신할 때는 101개 기준이 들어 있는 `별표 7` HWP를
원문으로 사용한다. HWP 원문은 저장소에 커밋하지 않고 출처 URL·SHA-256만
기준팩에 기록하며, 갱신 후 새 버전으로 서명한다.

```sh
uv run python scripts/generate_technical_alpha_packs.py \
  --nis-source /path/to/nis-2026.pdf-or-hwp \
  --isms-hwp "/path/to/[별표 7] 인증기준.hwp" \
  --output /tmp/criteria-packs
uv run python scripts/verify_criteria_source.py \
  --pack /tmp/criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json \
  --source /path/to/nis-2026.pdf-or-hwp
uv run python scripts/verify_criteria_source.py \
  --pack /tmp/criteria-packs/org.ksecproof.isms-p-latest/manifest.json \
  --source "/path/to/[별표 7] 인증기준.hwp"
uv run python scripts/criteria_pack.py sign \
  /tmp/criteria-packs/org.ksecproof.isms-p-latest/manifest.json \
  --key /path/to/criteria-ed25519.key \
  --key-id criteria-key-01 \
  --output criteria-packs/org.ksecproof.isms-p-latest/manifest.json
```

Signing writes a new manifest only to the explicit `--output` path. Verification
returns exit status 0 only when both the signature and all governance gates
pass.

`--nis-source` accepts PDF text or a native HWP containing all 100 questions. A
press-release HWP that does not contain the complete question table is rejected;
it must not be used as a substitute for the official full indicator source.
The source verifier additionally checks SHA-256, row count, control IDs, and
criterion names against the generated manifest. It never changes a pack or
turns a Technical Alpha DRAFT into an approved pack.
