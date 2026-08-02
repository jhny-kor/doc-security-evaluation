# K-SecProof PRD v1.1 보강 요약

## 1. 검토 결론

원본 v1.0은 일반적인 아이디어 수준을 넘어 제품 원칙, DocumentIR, 파서 교차검증, 규칙·LLM 분리, 폐쇄망 배포, 라벨링과 지표까지 갖춘 수준 높은 초안이다. 다만 실제 구현·파일럿·상용납품 단계에서는 다음 문제가 있었다.

1. `(통제×문서)` 판정과 Finding이 혼합돼 다수 증적의 결합 평가가 어려움
2. `자동확정`이라는 처리상태가 “사람 최종승인” 원칙과 충돌
3. 파싱 실패·OCR 필요와 증적 미충족이 판정 상태에 섞임
4. 기준팩에 출처·권리·허가·서명·테스트 규격이 부족
5. CriteriaPack 폐기 시 키 파기 요구가 과거 실행 재현성과 충돌
6. DocumentIR과 의미 Fact의 경계가 불명확
7. 규칙 YAML이 임의 코드로 확장될 위험과 충돌 집계 규칙이 미정
8. LLM confidence가 모델 자기평가로 오해될 여지가 있음
9. prompt injection, span allowlist, 모델·프롬프트 registry가 부족
10. 화면, API, 오류코드, job 상태, 보고서 규격이 구현 가능한 수준으로 정의되지 않음
11. DB hash chain만으로 관리자 변조를 막는다는 전제가 과도함
12. 300문서 전문가 라벨링을 단계 0 선행조건으로 두어 초기비용이 큼
13. 정확도 분모에서 판단불가·수동검토를 제외하면 성능이 과장될 수 있음
14. 실제 납품 이미지와 모델 가중치 기준의 OSS·콘텐츠 권리 게이트가 부족
15. 오프라인 설치·업데이트·백업·복구·운영 runbook이 추상적임

## 2. 핵심 구조 변경

### 2.1 평가 모델 분리

기존:

```text
통제 × 문서 → Finding 겸 판정
```

보강:

```text
Evidence / EvidenceVersion
       ↓
EvidenceLink (통제와 근거 구간의 관련성)
       ↓
ControlAssessment (통제와 증적묶음의 판정)
       ↓
Finding (구체적인 누락·불일치·품질문제)
       ↓
ReviewDecision (사람의 승인·변경)
```

이를 통해 정책서·점검결과·조치대장 여러 개가 함께 하나의 통제를 입증하는 구조를 표현할 수 있다.

### 2.2 상태 축 분리

```text
ParseState  : PARSED / OCR_REQUIRED / DRM_BLOCKED / FAILED ...
Verdict     : COMPLIANT / PARTIAL / NON_COMPLIANT / UNDETERMINED
ReviewState : SYSTEM_PROPOSED / MANUAL_REVIEW_REQUIRED / REVIEW_APPROVED / REVIEW_OVERRIDDEN
Applicability: APPLICABLE / NOT_APPLICABLE / OUT_OF_SCOPE / UNDECIDED
```

시스템 능력 부족, 문서 부족, 통제 적용성, 사람 처리상태를 서로 다른 필드로 분리했다.

### 2.3 기준팩을 실행 패키지로 재정의

CriteriaPack에 다음을 필수화했다.

- 통제와 요구요소
- 증적 유형과 조합
- 적용성 질문
- 규칙 바인딩
- 검색 키워드·동의어
- positive/negative/edge fixture
- 출처·권리·허가정보
- 작성자·승인자 분리
- 서명·해시·호환버전
- Draft→Review→Approved→Active→Retired/Revoked 생명주기

### 2.4 DocumentIR와 Fact 분리

- DocumentIR: 문단·표·도형·각주·위치 등 원문 구조
- Fact: 시행일·버전·승인상태·점검주기·수치 등 의미가 부여된 값

파서가 의미를 추측하지 않고, Fact extractor가 근거 span과 함께 구조화하도록 했다.

### 2.5 LLM 최소권한

- 파일·DB·네트워크·도구 접근 금지
- 검색된 후보 span만 입력
- 자유 인용 대신 span ID 반환
- span ID가 입력 allowlist에 있는지 검증
- 모델 자기 신뢰도 미사용
- parser/retrieval/evidence 요소로 서버가 confidence 계산
- prompt injection 공격 코퍼스 필수

## 3. 추가된 구현 상세

- 15개 주요 UI 화면
- 80개 이상의 기능 요구사항과 수용기준
- DocumentIR v1.1 구조·locator·warning·canonical hash
- Fact 스키마와 P0/P1 fact 유형
- CriteriaPack 폴더·manifest·rights 예시
- 안전한 규칙 DSL과 P0 규칙 카탈로그
- RAG·검색·청킹·신뢰도 계산
- 단일노드/분리노드 배포 프로파일
- parser sandbox와 네트워크 영역
- ExecutionManifest 재현정보
- 위협모델·입력보안·XSS·prompt injection·ACL·키관리
- REST API와 job 이벤트
- 오류코드 카탈로그
- 보고서 종류·목차·상태·서명·민감정보 검토
- 성능·용량·RTO/RPO·관측성
- Parser/Assessment/Adversarial/Performance 코퍼스 분리
- 단계 0A 30~50문서 → 0B 100문서 → 출시 300문서의 점진적 라벨링
- selective accuracy와 coverage 동시 측정
- 수용시험과 출시 게이트
- OSS·모델·콘텐츠 권리 정책
- 오프라인 설치·업데이트·롤백·백업·복구 runbook
- 30개 리스크와 조기신호
- 단계 0 Go/Scope-down/Stop 판단기준

## 4. 원본에서 반드시 수정해야 하는 표현

| 원본 표현 | 권장 표현 |
|---|---|
| ISMS-P 공개 기준팩 탑재 | 공개 법령·고시와 독자 작성 규칙으로 구성한 ISMS-P 호환 기준팩 |
| 국정원 기준팩 | 이용권한·기관승인 증빙이 있는 기관 전용 기준팩 |
| 자동확정 | 시스템제안 또는 규칙충족제안 |
| 스캔 PDF 판단불가 | ParseState `OCR_REQUIRED`, 통제평가는 보류 |
| Finding = 통제×증적 판정 | ControlAssessment와 Finding 분리 |
| 기준팩 폐기 시 즉시 키 파기 | 신규사용 차단 후 보존기간·과거실행 참조 종료 시 승인 폐기 |
| 감사로그 hash chain | hash chain + 별도 키 서명 체크포인트 + WORM/별도 저장 |
| 모델 confidence | 서버 계산 confidence components |
| 300건 단계 0 선행 | 30~50→100→300 점진적 확대 |

## 5. 우선 구현 순서

1. CriteriaPack 권리모델과 DocumentIR 계약 확정
2. 30~50건 Parser Corpus로 rhwp/kordoc 실측
3. Evidence/EvidenceVersion/EvidenceLink/ControlAssessment/Finding DB 모델
4. 안전 업로드와 parser sandbox
5. Fact extractor와 규칙 DSL
6. 통제 매트릭스·근거 뷰어·ReviewDecision
7. 규칙 전용 MVP 파일럿
8. 검색·로컬 LLM을 제한적으로 추가
9. 오프라인 업데이트·SBOM·복구체계 완성
10. 300문서·30~50 증적묶음 출시 평가

## 6. 최종 판단

보강 후 PRD는 구현팀이 데이터 모델, 서비스 경계, 화면, API, 테스트, 운영방식을 별도 추측하지 않고 개발계획과 기능명세로 분해할 수 있는 수준이다. 다음 산출물은 PRD를 다시 늘리는 것이 아니라 아래 순서가 적절하다.

```text
DocumentIR JSON Schema
CriteriaPack JSON Schema
DB ERD
API OpenAPI 명세
Parser Benchmark Plan
P0 화면 와이어프레임
Rule Catalog v1
Threat Model
단계 0 실행계획서
```
