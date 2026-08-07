# Windows 폐쇄망 배포

이 배포판은 `Windows x86_64 + K-SecProof-Setup.exe`를 기준으로 하는 Technical Alpha다. 설치 후 실행 파일은 `127.0.0.1`에만 바인딩하고 기본 브라우저를 연다. PostgreSQL, Docker, Python, 인터넷은 폐쇄망 실행 시 필요하지 않다.

## 인터넷 연결된 Windows에서 빌드

준비물:

- Windows x86_64
- Python 3.12, 3.13, or 3.14
- Inno Setup 6의 `iscc.exe`가 PATH에 등록된 상태

PowerShell에서 저장소 루트로 이동해 실행한다.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\build_windows.ps1
```

지원되는 Python이 없다고 나오면 Python 3.14를 설치한 뒤 PowerShell을 새로 열어 다시 실행한다.

```powershell
winget install --id Python.Python.3.14 -e
py -3.14 --version
```

Python 3.12·3.13·3.14 모두 지원한다. 빌드 스크립트는 3.14를 우선 사용하고, 없으면 3.13·3.12 순서로 찾는다.

지원되는 Python이 없을 때 스크립트가 Python 3.12를 자동으로 설치하게 하려면:

```powershell
.\scripts\build_windows.ps1 -InstallPython312
```

Python 3.12·3.13·3.14 중 하나를 특정 경로에 설치했지만 `py`가 찾지 못하면 직접 경로를 지정한다.

```powershell
.\scripts\build_windows.ps1 -PythonPath "C:\Users\사용자명\AppData\Local\Programs\Python\Python314\python.exe"
```

설치 후 `SQLite local persistence could not be initialized`와 함께 `criteria.py`의 `FileNotFoundError`가 나오면 기준팩이 포함되지 않은 이전 번들입니다. 최신 저장소를 다시 받아 설치파일을 재생성하고, EXE 하나만 복사하지 말고 설치파일로 전체 번들을 설치한다.

결과물은 `dist\windows`에 생성된다.

- `K-SecProof-Setup-0.1.0.exe`: 설치파일
- `bundle-manifest.json`, `SHA256SUMS`: EXE 폴더 무결성 manifest
- `supply-chain\SBOM.cdx.json`, `supply-chain\SBOM.spdx.json`, `supply-chain\licenses.json`, `supply-chain\THIRD_PARTY_NOTICES.md`: 빌드 환경 기록

스캔 PDF OCR을 포함하려면 빌드 전에 `runtime\ocr`에 기관 승인 절차를 거친
`tesseract.exe`, `pdftoppm.exe`, `tessdata\kor.traineddata`,
`tessdata\eng.traineddata`를 넣고 각각의 출처·SHA-256을 기록한다. 이 실행 파일과
언어 데이터는 저장소에 포함하지 않는다. 파일이 없으면 다른 기능은 실행되지만
스캔 PDF는 `OCR_REQUIRED`로 남는다.

빌드 후 실행 파일을 실행하지 않고 번들 무결성을 먼저 확인한다.

```powershell
uv run python scripts/verify_windows_bundle.py --root dist\windows\K-SecProof
```

이 검사는 x86_64 대상, 런타임 인터넷 미사용, EXE와 세 기준팩의 파일
존재·SHA-256을 확인한다. 실제 설치·업데이트·롤백과 폐쇄망 브라우저
접속은 Windows 검증 기록으로 별도 남겨야 한다.

Inno Setup 없이 EXE 폴더와 manifest만 만들 때:

```powershell
.\scripts\build_windows.ps1 -SkipInstaller
```

빌드 스크립트가 PyInstaller와 Python 의존성을 인터넷에서 받는다. 생성된 설치파일과 manifest를 해시 확인 후 반입하면 실행 시 인터넷이 필요하지 않다.

## 설치 후 설정

설치파일은 기본적으로 실행한 Windows 계정의 `%LOCALAPPDATA%\K-SecProof`를 데이터 루트로 사용한다. 문서 원본은 암호화된 `objects` 폴더에, 메타데이터·판정·감사 이벤트는 `ksecproof.sqlite3`에 저장된다. 설치 제거 시 이 데이터 폴더는 삭제하지 않는다. 여러 담당자가 같은 데이터를 공유해야 할 때만 `KSECPROOF_DATA_ROOT`를 기관 ACL이 적용된 별도 경로로 지정한다.

설치 시 제공되는 `%PROGRAMDATA%\K-SecProof\config.example.env`를 사용자 데이터 루트의 `config.env`로 복사해 기관 환경을 설정한다. `%PROGRAMDATA%\K-SecProof\config.env`에 둔 공용 설정도 읽지만 사용자 파일과 기존 프로세스 환경변수가 우선한다.

```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\K-SecProof" | Out-Null
Copy-Item "$env:PROGRAMDATA\K-SecProof\config.example.env" "$env:LOCALAPPDATA\K-SecProof\config.env"
```

- `KSECPROOF_AV_COMMAND`: 기관 AV 또는 ClamAV 명령. 미설정 시 Technical Alpha에서는 `NOT_CONFIGURED_DEV`로 기록된다.
- `KSECPROOF_RHWP_COMMAND`: 선택적 HWP shadow parser argv 경로(레거시 이름). 기본 HWP 파싱에는 필요하지 않다.
- `KSECPROOF_RHWP_SHADOW_COMMAND`: 선택적 HWP/HWPX 교차검증용 두 번째 parser 경로.
- `KSECPROOF_KORDOC_PDF_SHADOW_COMMAND`: 선택적 텍스트 PDF 교차검증용 `scripts/kordoc_shadow.mjs` argv 경로.
- `KSECPROOF_KORDOC_PACKAGE`: `kordoc` 4.5.x 압축 해제 디렉터리 또는 `dist/index.js` 경로.
- `KSECPROOF_OCR_ENABLED`: 스캔 PDF의 로컬 OCR 사용 여부. 번들 OCR 도구가 있을 때 `1`로 설정한다.
- `KSECPROOF_OCR_LANG`: Tesseract 언어 데이터 조합. 기본값은 `kor+eng`이다.
- `KSECPROOF_OCR_TESSERACT`, `KSECPROOF_OCR_PDFTOPPM`: 승인된 로컬 `tesseract.exe`·`pdftoppm.exe` 절대 경로. 번들 경로는 런처가 자동 설정한다.
- `KSECPROOF_OCR_TESSDATA_PREFIX`: `kor.traineddata`·`eng.traineddata`가 있는 로컬 `tessdata` 경로.
- `KSECPROOF_SHADOW_PARSE_MODE`: `risk`(기본값)는 짧거나 정책·승인·버전 문서와 표본 문서만 shadow parser를 실행하고, `always`는 모든 문서를 검사한다. `off`는 교차검증을 비활성화한다.
- `KSECPROOF_SHADOW_SAMPLE_RATE`: 안정 문서 표본 비율. 기본값은 `0.10`이며, 고위험 문서는 이 값과 무관하게 검사한다.
- `KSECPROOF_RENDER_CROSSCHECK_ENABLED`: `1`이면 PDF 첫·중간·마지막 페이지를 로컬 OCR로 다시 렌더링해 텍스트 anchor를 비교한다. 엔진이 없거나 불일치하면 품질 게이트가 검토 필요로 남는다.
- `KSECPROOF_NIS_2026_CRITERIA_PACK`: 기본 번들 DRAFT를 기관 승인·서명 완료 기준팩으로 교체할 때의 manifest 경로.
- `KSECPROOF_ISMS_P_CRITERIA_PACK`: 기본 번들 DRAFT를 기관 승인·서명 완료 기준팩으로 교체할 때의 manifest 경로.
- `KSECPROOF_REPORT_STAGE`: 기본값은 `TECHNICAL_ALPHA`. `RULES_MVP`·`PILOT`은 아래 세 경로의 strict readiness PASS가 있어야만 사용할 수 있다.
- `KSECPROOF_RELEASE_EVIDENCE_PATH`, `KSECPROOF_RELEASE_METRICS_PATH`, `KSECPROOF_RELEASE_EVIDENCE_ROOT`: `scripts/pilot_readiness.py`에 사용한 서명 증적·metrics·artifact 루트.

Rules MVP/Pilot로 승격한 실행은 Technical Alpha와 보안 경계가 다르다. 기관
AV 명령, 암호화 객체 저장소, 격리 parser worker와 그 queue 또는 승인된
parser command가 모두 설정되어야 하며, 하나라도 없으면 실행을 시작하지
않는다. 설치파일의 기본 설정은 Technical Alpha 전용이다.

경로에 공백이 있으면 큰따옴표로 감싸되, Windows 명령 문자열은 셸을 거치지 않는다. 예시는 `C:/Program Files/...`처럼 `/`를 사용한다.
shadow command의 실행 파일·스크립트 경로는 절대 경로로 지정한다. 앱이
임시 격리 작업 디렉터리에서 child parser를 실행하므로
`python scripts/rhwp_shadow.py` 같은 저장소 상대 경로는 동작하지 않는다.

## 현재 실행 경계

- HWPX와 텍스트 PDF는 내장 파서로 처리한다.
- HWP 5.x는 내장 OLE/record 파서로 텍스트·표 셀을 추출한다. `scripts/rhwp_shadow.py`를 고정 sidecar로 등록하면 HWP/HWPX를 교차검증한다.
- 텍스트 PDF는 `scripts/kordoc_shadow.mjs`를 등록하면 위험도 정책에 따라 kordoc 결과와 텍스트를 교차검증한다. 고위험 문서에서 shadow parser가 없으면 `SHADOW_PARSER_UNAVAILABLE` 경고가 남고 품질 게이트가 자동 준수 판정을 막는다. 안정 문서 표본 제외는 `SHADOW_PARSER_SKIPPED` 정보로 기록된다.
- 스캔 PDF는 번들된 Tesseract/Poppler와 언어 데이터가 있을 때 로컬 OCR을 실행한다. OCR 결과에는 `OCR_DERIVED`가 남고 품질 게이트는 원문 대조·검토자 확인 전 `UNDETERMINED`로 유지한다. 엔진이 없거나 실패하면 `OCR_REQUIRED`로 종료한다.
- 기본 기준팩은 `org.ksecproof.dev-document-control`과 두 source-derived DRAFT 트랙팩이며, 공식 ISMS-P·국정원·KISA 인증 또는 적합성 판정이 아니다.
- 두 트랙은 Technical Alpha에서 100·101개 기준을 실행하고, 운영 환경에서 승인된 기준팩이 없으면 `UNMEASURED`로 표시된다. 공통 문서·증적 품질 게이트와 분리된다.
- 사람 검토 전 결과는 시스템 제안이다.
- 개발 기준팩·실제 자료 권리·전문가 이중 라벨링을 확보하기 전에는 Rules MVP 성능을 주장하지 않는다.
- 보고서 단계 환경변수만 바꾸어 Rules MVP/Pilot으로 표시할 수 없다. 앱이 동일한 기준팩·증적 hash·신뢰키로 readiness를 다시 확인한다.

## 폐쇄망 반입 점검

1. 온라인 Windows에서 설치파일과 `SHA256SUMS`를 생성한다.
2. 반입 매체에서 설치파일 SHA-256을 확인한다.
3. 폐쇄망 Windows에서 설치·실행·브라우저 접속을 확인한다.
4. 테스트 문서로 HWPX·텍스트 PDF·스캔 PDF의 OCR 추출·`OCR_DERIVED`·엔진 미설정 시 `OCR_REQUIRED` 결과를 확인한다.
5. 앱 종료 후 재실행해 프로젝트와 결과가 SQLite에서 복구되는지 확인한다.
6. 실제 파일을 쓰기 전 기관 AV와 승인된 HWP shadow parser(사용하는 경우)를 `config.env`에 등록하고 재시험한다.

최종 기관 파일럿은 x86_64 Windows 실제 설치 로그, AV 동작, 백업·복구, 오프라인 업데이트·롤백 증거를 별도로 남겨야 한다.
