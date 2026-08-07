# Technical Alpha 범위

이 문서는 `K-SecProof_PROJECT_PRD_v1.1_detailed.md`의 첫 구현 범위를 고정한다. 현재 저장소에는 승인된 실제 자료·권리 원장·독립 전문가 2인이 없으므로 Rules MVP 또는 Pilot Release를 선언하지 않는다.

## 포함

- HWP 5.x magic-byte 분류와 내장 OLE/record/text/table 파서
- HWPX ZIP/XML 안전검사와 표준 XML 텍스트·표 구조 추출
- 텍스트 PDF 페이지·텍스트·locator 추출, 로컬 오프라인 OCR을 통한 스캔 PDF 보조 추출
  (OCR 결과는 원문 대조·검토자 확인 전 자동 준수 판정을 하지 않음)
- DocumentIR 1.1 (`schemas/document-ir-1.1.schema.json`), ExtractedFact/DocumentFacts
  (`schemas/extracted-facts-v1.schema.json`), CriteriaPack v1, ExecutionManifest, API error JSON 계약
- 개발용 기준팩 `org.ksecproof.dev-document-control`
- 국정원 2026 사이버보안 실태평가 100개·ISMS-P 세부점검항목 101개를 source-register와 함께 DRAFT Technical Alpha 기준팩으로 등록
- 두 트랙의 각 기준을 deterministic document-evidence 규칙으로 실행하고, 근거 locator·상태·수동검토 필요 여부를 화면·보고서에 표시
- DRAFT 기준팩은 개발·Technical Alpha에서만 활성화하며, 승인 기준팩이 없는 운영 환경은 `UNMEASURED`로 종료
- Technical Alpha에서는 담당자가 `DRAFT` 보고서를 생성할 수 있고, Rules MVP/Pilot에서는 실행·`FINAL_INTERNAL` 생성 모두 검토자와 보존정책을 요구
- 제목/유형, 시행일/기간, 승인, 버전, 표지/개정이력, 필수 증적, 수행 결과, 증적 기간, 주기 정합, 품질 게이트의 10개 결정적 규칙
- 업로드 격리·SHA-256·magic/ZIP/XML 제한·UUID 객체키·구조화 오류
- FastAPI 최소 API, 프로젝트 ACL 헤더, Idempotency-Key, cursor 목록, 검토 결정 append-only 모델
  (Rules MVP/Pilot 단계의 모든 인증된 쓰기 요청은 키를 필수로 검증)
- JSON/HTML/PDF Technical Alpha 보고서 snapshot, SHA-256, Ed25519 서명, 감사 hash chain
- 프로젝트·실행 매니페스트·Finding 조회 API와 출시 단계명 fail-closed 검증
- 로컬 프로젝트 목록·불러오기·템플릿 복제와 실행 결과의 기준·통제·증적 변화 비교
- SHA-256 기반 대용량 증적 분할 업로드와 중단 후 로컬 브라우저 재개
- PostgreSQL 16 runtime snapshot·polling queue·assessment worker, Docker Compose
- PostgreSQL normalized reporting projection for projects, evidence, parser artifacts, facts, runs, assessments, findings, reviews, reports, and audit events; runtime snapshots remain the lossless restore source
- Windows x86_64 Technical Alpha용 SQLite runtime snapshot, 암호화 객체 폴더, PyInstaller/Inno Setup 배포 경로
- AES-GCM 객체 암호화, HMAC 세션·Argon2id local auth·CSRF, ACL·metrics·감사 checkpoint API
- rootless/no-network parser worker profile와 암호화 객체 read path
- criteria-pack Ed25519 서명·권리·maker-checker·호환성 admission gate
- 기준팩 lifecycle 실행 차단, 규칙별 input/output/result hash·trace, 파서 레지스트리 조회
- signed offline update manifest의 버전·artifact hash·신뢰키 검증
- 등록된 모든 규칙의 positive/negative/boundary/ambiguous/parser-warning/regression fixture 실행
- 오프라인 bundle, SBOM/license inventory, parser-lock, backup/restore·RPO/RTO·release gate 도구
- Rules MVP/Pilot readiness 도구: 독립 이중 라벨링 metric 계산과 승인·보안·오프라인·복구·UAT 증거의 fail-closed 판정
- 기관 제공 메타데이터와 실제 증적 파일을 안전하게 SHA-256 manifest로 묶고 서명 단계로 넘기는 `scripts/prepare_pilot_evidence.py`

## 현장 증적이 필요한 출시 선행조건

- 30건 이상 승인된 실제 비DRM 문서와 5~10개 증적묶음
- 기준 콘텐츠의 이용·반입·라벨링 권리와 기준팩 승인 서명
- 보안/ISMS-P 독립 전문가 2인의 이중 라벨링 및 kappa 0.7 이상
- native HWP·rhwp/kordoc shadow exact artifact benchmark의 실제 artifact pin과 45건 코퍼스, 2GB/120초/P95 게이트 결과
- 기관 운영망에서의 parser worker OCI digest·egress 증거, ClamAV/기관 AV fail-closed 연동
- 고정 Chromium/Noto Sans KR 패키지와 x86_64 Linux 오프라인 설치·롤백
- 기관 PostgreSQL 운영 계정 분리, backup/restore·RPO/RTO 리허설, WORM 연동
- M-01~M-12 정확도·false-compliant·시간절감·검토 override·외부송신 지표

`scripts/pilot_readiness.py`는 위 증거 파일의 서명·경로·SHA-256·생성물
형식과 수치를 자동으로 판정하지만 증거를 생성하거나 사실을 대신할 수 없다. 현재
체크인된 기준팩은 계속 `TECHNICAL_ALPHA_ONLY`로 제한된다. 따라서 코드는
Rules MVP/Pilot을 판정할 준비가 되었지만, 외부 기관 자료·권리·전문가·현장
설치 결과가 공급되기 전에는 제품 단계 자체를 완료로 표시하지 않는다.

## 제외

HWP 3.x, HWPML, DOCX, XLS/XLSX, 클라우드 OCR·외부 문서 전송, AI/RAG/LLM, SSO, 외부 연동, HWPX 쓰기, 멀티테넌시, HA, Redis/Celery, React SPA, pgvector, MinIO.

## 명시적 주장 제한

자료·권리·전문가 확보 전에는 개발용 기준팩을 사용한 기술검증 결과만 제공한다. 보고서에는 다음 면책문구를 항상 포함한다.

> 본 결과는 K-SecProof Technical Alpha의 결정적 사전점검 제안이며 공식 인증·심사·ISMS-P 적합성 판단이 아닙니다. 입력 자료와 파서 품질, 기준팩 권리 및 사람의 검토 상태를 별도로 확인해야 합니다.
