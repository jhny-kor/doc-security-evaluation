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
- application, DocumentIR, and Python compatibility ranges matching the
  running versions; and
- no official NIS/KISA content. Official material is not copied into this
  repository.

The checked-in `org.ksecproof.dev-document-control` pack is synthetic,
unsigned, and intentionally usable only with status `DEVELOPMENT_ONLY`. The
registry may activate it only when the caller explicitly supplies
`development=True`; it cannot be promoted implicitly.

## CLI

The CLI never reads a signing key from an environment variable. Supply a raw
32-byte key, base64-encoded key, or PEM key explicitly:

```sh
python scripts/criteria_pack.py sign manifest.json \
  --key private-ed25519.key --key-id criteria-key-01 --output signed.json
python scripts/criteria_pack.py verify signed.json --key public-ed25519.key
```

Signing writes a new manifest only to the explicit `--output` path. Verification
returns exit status 0 only when both the signature and all governance gates
pass.
