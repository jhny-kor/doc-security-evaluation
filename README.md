# K-SecProof

K-SecProof is a rules-centered Technical Alpha for pre-checking Korean security evidence documents. It keeps parser output, deterministic facts, rule findings, human review, and report snapshots separate so an automatic proposal cannot be mistaken for an official certification decision.

## Local run

```bash
uv sync --python 3.12
uv run ksecproof
```

Open `http://127.0.0.1:8000/`. Local development uses an in-memory repository. The Compose stack sets `KSECPROOF_STORE=postgres` and includes PostgreSQL-backed runtime persistence and an assessment worker; start the worker profile for queued runs. Production startup requires `DATABASE_URL`, an encrypted object key, a signed approved criteria pack, and an AV command.

For the explicit local-session deployment option, generate a PBKDF2 user record and place it in `KSECPROOF_AUTH_USERS_JSON`:

```bash
uv run python scripts/auth_user.py owner --role operator --role admin
```

Set `KSECPROOF_AUTH_MODE=external` when an institution supplies an external identity provider instead.

```bash
uv run pytest
uv run ruff check .
```

## Release boundary

This checkout is Technical Alpha only. It uses the development-only criteria pack `org.ksecproof.dev-document-control`; it does not claim ISMS-P compatibility, measurement validity, or production accuracy. See [MVP_SCOPE.md](docs/MVP_SCOPE.md) and the detailed PRD for the Stage 0A evidence, rights, and two-expert gates.
