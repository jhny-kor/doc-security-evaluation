# K-SecProof

K-SecProof is a rules-centered Technical Alpha for pre-checking Korean security evidence documents. It keeps parser output, deterministic facts, rule findings, human review, and report snapshots separate so an automatic proposal cannot be mistaken for an official certification decision.

## Local run

```bash
uv sync --python 3.12  # Python 3.14도 지원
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

## Windows 폐쇄망 EXE

인터넷 연결된 Windows x86_64에서 Python 3.12~3.14와 Inno Setup을 준비한 뒤 다음을 실행하면 PyInstaller EXE와 설치파일을 만든다.

```powershell
.\scripts\build_windows.ps1
```

Inno Setup 없이 EXE 폴더만 만들려면 `-SkipInstaller`를 사용한다. 설치판은 PostgreSQL/Docker 없이 SQLite와 암호화된 로컬 객체 폴더를 사용하며, 기본 데이터 루트는 `%LOCALAPPDATA%\K-SecProof`다. 상세한 반입 절차와 현재 경계는 [WINDOWS_OFFLINE.md](docs/WINDOWS_OFFLINE.md)를 따른다.

## Release boundary

This checkout is Technical Alpha only. It uses the development-only criteria pack `org.ksecproof.dev-document-control`; it does not claim ISMS-P compatibility, measurement validity, or production accuracy. See [MVP_SCOPE.md](docs/MVP_SCOPE.md) and the detailed PRD for the Stage 0A evidence, rights, and two-expert gates.
