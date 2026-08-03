# K-SecProof operations and release evidence

These utilities are deliberately offline and non-destructive. They inspect
local exports and extracted release bundles; they do not run `pg_dump`, call an
object store, contact a KMS, delete files, or contact any external service.

## Backup set and restore rehearsal

Export PostgreSQL, the object volume, and the key/KMS recovery manifest using
the institution's approved process, then record their local metadata:

```bash
uv run python scripts/backup_restore.py snapshot \
  --postgres /rehearsal/postgres.dump \
  --objects /rehearsal/objects \
  --keys /rehearsal/key-recovery.json \
  --output /rehearsal/backup-set.json
```

The manifest records SHA-256, size, modification time, and all three required
backup families. A dry run prints the same planned metadata without writing the
output file: add `--dry-run`. A database/object backup without recoverable keys
is incomplete and fails restore verification.

Restore into a disposable local layout with `postgres/`, `objects/`, and
`keys/` directories and verify it:

```bash
uv run python scripts/backup_restore.py restore-verify \
  --manifest /rehearsal/backup-set.json --restore-root /rehearsal/restored
```

Exit status 0 means every recorded file exists with matching size and hash.
Any missing, changed, symlinked, or malformed entry returns 1. This verifies
the restore artifact set, not a live PostgreSQL boot or application migration;
those steps remain part of the institution's isolated rehearsal procedure.

Measure RPO and RTO from recorded UTC timestamps:

```bash
uv run python scripts/backup_restore.py measure \
  --last-known-good 2026-08-02T00:00:00Z \
  --incident-at 2026-08-02T02:00:00Z \
  --restore-started 2026-08-02T02:10:00Z \
  --restore-completed 2026-08-02T02:42:00Z
```

The output reports seconds and `PASS`/`FAILED` gates. The PRD defaults are RPO ≤
24 hours and RTO ≤ 8 hours; the rehearsal record must also include the measured backup-set identity,
operator, environment, and restore verification result.

Offline application updates use a signed, monotonic manifest. The public key is
supplied out-of-band and is never trusted merely because it is embedded in the
manifest:

```bash
uv run python scripts/offline_update.py sign update.json \
  --key release-ed25519.key --key-id release-key-01 \
  --output signed-update.json
uv run python scripts/offline_update.py verify signed-update.json \
  --key-id release-key-01 --public-key release-ed25519.pub \
  --current-version 0.1.0
```

The verifier rejects an unsigned or untrusted manifest, path traversal,
duplicate artifacts, invalid SHA-256 values, and updates that are not strictly
newer than the installed version. Rollback is a separate signed manifest whose
`previous_version` matches the currently installed version.

Verify the database runtime role separately in the disposable PostgreSQL
environment. The command checks `has_table_privilege()` and fails if the app
role can update or delete audit rows:

```bash
uv run python scripts/verify_postgres_privileges.py \
  --database-url "$DATABASE_URL" --role ksecproof_app
```

## Offline release gates

Generate the reproducible local Python inventory before assembling the bundle:

```bash
uv run python scripts/generate_supply_chain.py --output dist/supply-chain
```

This is an inventory, not a vulnerability approval; unknown licenses and
missing SAST/secret/AV/container evidence remain release blockers.

Run the checker against an extracted bundle. It never downloads or executes an
artifact:

```bash
uv run python scripts/release_gates.py --root dist/ksecproof-offline
```

The report requires an x86_64-verified bundle manifest and at least one
detectable artifact in each family: SBOM,
licenses/NOTICE, secrets scan, SAST, container evidence, AV/ClamAV evidence,
Chromium/Playwright, and fonts. Use explicit paths when names are non-standard:

```bash
uv run python scripts/release_gates.py --root bundle \
  --artifact SBOM=provenance/custom-sbom.json \
  --artifact AV=security/institution-av-manifest.json \
  --output bundle/release-gates.json
```

`--dry-run` prints the report without writing `--output`. A complete report is
necessary but not sufficient for production approval: signatures, CVE policy,
rights review, parser isolation, outbound-network blocking, and the live
PostgreSQL/restore rehearsal still require their own evidence.

The lower-level bundle builder can enforce the complete release artifact
family before writing a manifest. `--release` requires parser wheels and npm
tarballs, migration SQL, criteria-pack JSON, Noto/font files, AV data, an OCI
digest record, SBOM, and a license/NOTICE file; omit it only for a Technical
Alpha rehearsal:

```bash
uv run python scripts/build_offline_bundle.py --release \
  --output dist/ksecproof-offline \
  --artifact /release/rhwp.whl \
  --artifact /release/kordoc.tgz \
  --artifact /release/migrations-005.sql \
  --artifact /release/criteria-pack-approved.json \
  --artifact /release/NotoSansKR.ttf \
  --artifact /release/clamav.cvd \
  --artifact /release/oci-image-digest.txt \
  --artifact /release/SBOM.cdx.json \
  --artifact /release/NOTICE
```

Rules MVP/Pilot readiness is evaluated separately from this bundle inventory:

```bash
uv run python scripts/pilot_metrics.py /rehearsal/labels.json --output /rehearsal/metrics.json
uv run python scripts/pilot_readiness.py --stage pilot \
  --evidence /rehearsal/pilot-evidence.json \
  --metrics /rehearsal/metrics.json \
  --pack /rehearsal/criteria-packs/nis/manifest.json \
  --pack /rehearsal/criteria-packs/isms-p/manifest.json
```

This command does not accept the bundled Technical Alpha packs as production
evidence and returns non-zero until every required gate is present and passing.
