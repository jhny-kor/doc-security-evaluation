# Technical Alpha 범위

이 문서는 `K-SecProof_PROJECT_PRD_v1.1_detailed.md`의 첫 구현 범위를 고정한다. 현재 저장소에는 승인된 실제 자료·권리 원장·독립 전문가 2인이 없으므로 Rules MVP 또는 Pilot Release를 선언하지 않는다.

## 포함

- HWP 5.x magic-byte 분류와 외부 `rhwp` 어댑터 계약
- HWPX ZIP/XML 안전검사와 표준 XML 텍스트·표 구조 추출
- 텍스트 PDF 페이지·텍스트·locator 추출, 스캔 PDF의 `OCR_REQUIRED` 종료
- DocumentIR 1.1, Fact, CriteriaPack v1, ExecutionManifest JSON 계약
- 개발용 기준팩 `org.ksecproof.dev-document-control`
- 제목/유형, 시행일/기간, 승인, 버전, 표지/개정이력, 필수 증적, 수행 결과, 증적 기간, 주기 정합, 품질 게이트의 10개 결정적 규칙
- 업로드 격리·SHA-256·magic/ZIP/XML 제한·UUID 객체키·구조화 오류
- FastAPI 최소 API, 프로젝트 ACL 헤더, Idempotency-Key, cursor 목록, 검토 결정 append-only 모델
- JSON/HTML/PDF Technical Alpha 보고서 snapshot, SHA-256, Ed25519 서명, 감사 hash chain
- PostgreSQL 16 runtime snapshot·polling queue·assessment worker, Docker Compose
- Windows x86_64 Technical Alpha용 SQLite runtime snapshot, 암호화 객체 폴더, PyInstaller/Inno Setup 배포 경로
- AES-GCM 객체 암호화, HMAC 세션·PBKDF2 local auth·CSRF, ACL·metrics·감사 checkpoint API
- rootless/no-network parser worker profile와 암호화 객체 read path
- criteria-pack Ed25519 서명·권리·maker-checker·호환성 admission gate
- 오프라인 bundle, SBOM/license inventory, parser-lock, backup/restore·RPO/RTO·release gate 도구

## 후속

- 30건 이상 승인된 실제 비DRM 문서와 5~10개 증적묶음
- 기준 콘텐츠의 이용·반입·라벨링 권리와 기준팩 승인 서명
- 보안/ISMS-P 독립 전문가 2인의 이중 라벨링 및 kappa 0.7 이상
- rhwp/kordoc exact artifact benchmark, 45건 코퍼스, 2GB/120초/P95 게이트
- 기관 운영망에서의 parser worker OCI digest·egress 증거, ClamAV/기관 AV fail-closed 연동
- 고정 Chromium/Noto Sans KR 패키지와 x86_64 Linux 오프라인 설치·롤백
- 기관 PostgreSQL 운영 계정 분리, backup/restore·RPO/RTO 리허설, WORM 연동
- M-01~M-11 정확도·false-compliant·시간절감 지표

## 제외

HWP 3.x, HWPML, DOCX, XLS/XLSX, OCR 실행, AI/RAG/LLM, SSO, 외부 연동, HWPX 쓰기, 멀티테넌시, HA, Redis/Celery, React SPA, pgvector, MinIO.

## 명시적 주장 제한

자료·권리·전문가 확보 전에는 개발용 기준팩을 사용한 기술검증 결과만 제공한다. 보고서에는 다음 면책문구를 항상 포함한다.

> 본 결과는 K-SecProof Technical Alpha의 결정적 사전점검 제안이며 공식 인증·심사·ISMS-P 적합성 판단이 아닙니다. 입력 자료와 파서 품질, 기준팩 권리 및 사람의 검토 상태를 별도로 확인해야 합니다.
