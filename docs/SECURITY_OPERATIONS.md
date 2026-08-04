# Security and offline operation notes

## Parser worker boundary

The FastAPI process exposes the adapter contract and safe input checks. The
supplied worker profile runs the parser daemon with a rootless user, read-only
root filesystem, network disabled, dropped capabilities, bounded `/tmp`,
CPU/memory/PID/file limits, and a 120-second timeout. The assessment worker
places only an object UUID and evidence metadata in a shared file queue; the
parser daemon reads the encrypted object and emits structured JSON. It never
receives a host path or credentials.

The default HWP adapter is an in-process OLE/record parser. `KSECPROOF_RHWP_COMMAND` and `KSECPROOF_RHWP_SHADOW_COMMAND` are optional administrator-configured argv prefixes for the `rhwp_shadow.py` adapter; `KSECPROOF_KORDOC_PDF_SHADOW_COMMAND` is the corresponding PDF adapter. They are never executed through a shell. They remain absent by default, so cross-parser parity is still a release gate.

On x86_64 Linux, the pinned rhwp wheel may require `libexpat1`, `libfreetype6`,
and an administrator-selected `KSECPROOF_SHADOW_LD_PRELOAD` such as
`/usr/lib/x86_64-linux-gnu/libfreetype.so.6`. Only this explicit preload is
passed to the shadow child; the host `LD_PRELOAD` is never inherited.

To run the isolated one-shot worker against an object already stored in the
read-only object volume:

```bash
docker compose --profile worker run --rm parser-worker /worker/input/<object-uuid>
```

The worker has no network, a read-only root, dropped capabilities, a rootless
user, bounded temporary storage, and a 2 GiB memory/PID limit. The assessment
worker is configured for this queue in `docker-compose.yml`. If the queue
daemon is absent, the run fails closed with a parser timeout or worker error
and cannot propose `COMPLIANT`.

## Antivirus

Development fixtures may show `NOT_CONFIGURED_DEV`. With `KSECPROOF_ENV=production`, upload fails closed unless `KSECPROOF_AV_COMMAND` is configured and returns a clean result. Malware, scanner errors, and timeouts are structured failures.

## Session authentication

The local session option uses an HMAC-signed, eight-hour HttpOnly cookie and a
double-submit CSRF token. New local user records use Argon2id; existing PBKDF2
records remain verifiable and are rehashed after a successful local login.
Production requires a non-default session secret and an Argon2id user record in
`KSECPROOF_AUTH_USERS_JSON`, unless
`KSECPROOF_AUTH_MODE=external` is selected for institution SSO. Header identity
is accepted only in development.

## Audit and reports

The Technical Alpha audit log is append-only in the application model, hash-chained, and checkpoint-signed with Ed25519. Until an external WORM target is integrated, user-facing text says “변조 탐지 가능” and never “변경 불가”. Report revisions are new snapshots; existing report bytes are not overwritten.

Compose bootstraps a `postgres` migration role and a separate `ksecproof_app` runtime role. The latter receives runtime queue/snapshot INSERT/UPDATE privileges and audit INSERT/SELECT only; an institution must provision the equivalent roles and verify `has_table_privilege()` before production use.

## Offline bundle

An x86_64 Linux release bundle must contain the OCI image digest, Python wheels, Node/npm tarballs for the pinned shadow parser, Noto Sans KR, ClamAV data or the institution AV package, migration SQL, criteria-pack rights/signature data, SBOM, licenses/NOTICE, and SHA-256 manifest. Installation, update, rollback, backup, and clean restore are tested with outbound network blocked.
