# K-SecProof

K-SecProof is a rules-centered document evidence pre-checker. The checkout
contains the Rules MVP/Pilot lifecycle contracts—criteria execution, review,
retention and two-person destruction, audit checkpoints, offline install/
rollback, and recovery tooling—while release activation remains fail-closed
until institution evidence is supplied.

## Local run

```bash
uv sync --python 3.12  # Python 3.14도 지원
uv run ksecproof
```

Open `http://127.0.0.1:8000/`. Local development uses an in-memory repository. The Compose stack sets `KSECPROOF_STORE=postgres` and includes PostgreSQL-backed runtime persistence, an assessment worker, and a network-isolated parser worker. Start it with `docker compose --profile worker up -d`; the app and both workers share only the encrypted object and file-queue volumes. Production startup requires `DATABASE_URL`, an encrypted object key, a signed approved criteria pack, and an AV command. Strict production and Rules MVP/Pilot readiness additionally require `KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON` and, for signed evidence manifests, `KSECPROOF_TRUSTED_EVIDENCE_KEYS_JSON`; embedded public keys are not trusted by themselves.

The UI separates two evaluation tracks: the NIS 2026 cybersecurity evaluation and the ISMS-P latest verified official-material set. The bundle includes source-derived `DRAFT` Technical Alpha packs with 100 and 101 executable criteria respectively, so each track can be tested immediately. These bundled packs are not production-approved signatures. Production still requires an institution-approved signed replacement through `KSECPROOF_NIS_2026_CRITERIA_PACK` or `KSECPROOF_ISMS_P_CRITERIA_PACK`. The ten development rules appear separately as a common document/evidence quality gate.

Report stage labels are fail-closed: `KSECPROOF_REPORT_STAGE=RULES_MVP` or `PILOT` is accepted only when `KSECPROOF_RELEASE_EVIDENCE_PATH`, `KSECPROOF_RELEASE_METRICS_PATH`, and `KSECPROOF_RELEASE_EVIDENCE_ROOT` point to a strict `pilot_readiness.py` result whose requested stage is `PASS`. Without that result the report stays Technical Alpha.

보고서는 담당자도 `DRAFT`로 만들 수 있으며 미검토 수를 표시한다. `FINAL_INTERNAL`은 검토자 또는 관리자만 만들 수 있고 모든 실행 통제의 검토 결정이 필요하다. 화면과 보고서의 기준표에는 기준 ID·명칭·필수 여부·판정·검토상태가 함께 표시된다.

For the explicit local-session deployment option, generate an Argon2id user record and place it in `KSECPROOF_AUTH_USERS_JSON`:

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

## Rules MVP/Pilot gate

Rules MVP/Pilot is not activated by the bundled Technical Alpha packs. Supply
institution-approved signed replacements plus the real corpus, independent
double labels, security/offline/recovery evidence, and metrics. The offline
commands are documented in [PILOT_EVIDENCE.md](docs/PILOT_EVIDENCE.md).

## Release boundary

This checkout is Technical Alpha only. It uses the development-only common quality pack plus source-derived DRAFT mappings for the two evaluation tracks; it does not claim ISMS-P compatibility, measurement validity, or production accuracy. See [MVP_SCOPE.md](docs/MVP_SCOPE.md) and the detailed PRD for the Stage 0A evidence, rights, and two-expert gates.
