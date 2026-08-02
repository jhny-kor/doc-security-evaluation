# Project PRD: K-SecProof (가칭)

## 온프레미스 보안 증적 사전점검 및 근거추적 시스템

| 항목 | 내용 |
|---|---|
| 문서 버전 | 1.1 (구체화·제품화 보강본) |
| 원본 기준 | `K-SecProof_PROJECT_PRD.md` v1.0 |
| 작성자 | 김지현 |
| 개정일 | 2026-08-02 |
| 상태 | Draft — 단계 0의 타당성·권리·파서 게이트 통과 전까지 확정 아님 |
| 제품 형태 | 기관 내부망 설치형 웹 애플리케이션 및 비동기 분석 워커 |
| 기본 적용 기준 | 공개 법령·고시와 자체 작성 규칙으로 구성한 ISMS-P 호환 기준팩 |
| 선택 적용 기준 | 적법한 이용권한과 기관 승인 증빙을 등록한 기관 전용 기준팩 |
| 기본 배포 방식 | x86_64 Linux용 서명된 오프라인 컨테이너 번들 |
| 핵심 오픈소스 후보 | `rhwp`, `rhwp-python`, `kordoc` |

> **중요 고지**
> K-SecProof는 공식 인증·평가 시스템이 아니다. 시스템이 산출하는 결과는 기관 내부 사전점검과 증적 보완을 위한 참고자료이며, ISMS-P 인증기관·심사기관 또는 국가정보원의 공식 판단을 대체하지 않는다.

---

## 개정 이력

| 버전 | 일자 | 변경 |
|---|---|---|
| 0.1 | 2026-08-02 | 최초 1페이지 초안 |
| 0.2 | 2026-08-02 | DRM 리스크, 기준팩 반입 절차, IR 스펙, 라벨링 프로토콜, 판정 2축 분리 반영 |
| 1.0 | 2026-08-02 | 상세본. 기능 요구사항 ID화, DocumentIR v1, 규칙 카탈로그, LLM 가드레일, 지표, 리스크 레지스터 추가 |
| 1.1 | 2026-08-02 | 제품화 보강. 기준팩 권리관리, 도메인 모델 분리, 화면·API·상태머신, CriteriaPack 규격, Fact 계층, 규칙 DSL, LLM 보안, 위협모델, 오프라인 운영, 테스트·출시 게이트, 오류코드·보고서 규격 추가 |

---

# 0. 문서 목적과 의사결정 원칙

## 0.1 목적

이 문서는 K-SecProof의 제품 범위, 사용자 가치, 데이터·판정 모델, 기능 및 비기능 요구사항, 오픈소스 도입 경계, 보안·운영 조건, 테스트와 출시 게이트를 정의한다. 다음 이해관계자가 동일한 제품을 상상하고 구현·검증할 수 있을 정도의 구체성을 목표로 한다.

- 제품 책임자와 사업 담당자
- 보안·개인정보·ISMS-P 실무자
- 백엔드·프론트엔드·AI·인프라 개발자
- 품질보증 및 보안성 검토 담당자
- OSS·저작권·법무 검토 담당자
- 파일럿 기관의 시스템 관리자와 검토자

## 0.2 요구사항 표현

- **필수**: P0 출시를 위해 반드시 구현·검증해야 한다.
- **권장**: 기술·일정 여건이 허용되면 P0에 포함하되, 미포함 시 명시적 제약으로 남긴다.
- **P1/P2**: 후속 단계 범위다. P0 설계가 향후 추가를 막지 않아야 한다.
- 모든 기능 요구사항은 `FR-*`, 비기능 요구사항은 `NFR-*`, 보안 요구사항은 `SR-*`, 수용시험은 `AT-*` ID를 갖는다.

## 0.3 최상위 의사결정 원칙

1. **근거 없는 자동판정은 기능이 아니라 결함이다.**
2. **파서·모델·기준팩은 교체 가능해야 하며, 제품의 핵심 자산은 정규화 계약과 검토 이력이다.**
3. **문서에 없는 사실을 시스템이 보완해 쓰지 않는다.**
4. **시스템 능력 부족과 증적 부족을 같은 상태로 표현하지 않는다.**
5. **기준 콘텐츠의 이용권한이 확인되지 않으면 설치·활성화하지 않는다.**
6. **오픈소스의 대표 라이선스만 보지 않고 실제 납품 이미지에 포함된 전이 의존성과 모델 가중치를 검사한다.**
7. **공식 합격·불합격이라는 표현을 UI, API, 보고서에서 사용하지 않는다.**

## 0.4 현재 확정되지 않은 사항

다음은 본 문서에서 설계 경계를 정의하되, 단계 0에서 실측·승인 후 확정한다.

- 실제 파일럿 문서에서의 파서 조합과 파서별 역할
- 기관 전용 기준팩의 반입·열람·폐기 승인 절차
- 로컬 LLM 모델과 추론 런타임
- GPU 없는 기관 지원 범위
- 파일럿 고객의 구매 주체와 운영 주체
- 상용 배포 시 OSS·특허·기준 콘텐츠에 대한 최종 법무 의견

---

# 1. 배경과 문제 정의

## 1.1 현재 업무

ISMS-P 인증 심사와 국가·공공기관 사이버보안 관련 점검을 준비하는 조직은 통제별로 정책, 지침, 절차서, 시행문, 점검 결과, 결재 문서, 교육·훈련 결과, 자산·권한·위탁 대장 등 다수 증적을 제출한다. 실제 파일은 HWP/HWPX 중심이며 PDF, DOCX, XLS/XLSX, 이미지 스캔본이 혼재한다.

담당자가 반복하는 핵심 업무는 다음과 같다.

1. **범위 확정**: 평가 대상 조직·서비스·시스템·기간을 정한다.
2. **증적 인벤토리화**: 파일의 종류·버전·작성부서·평가기간·보안등급을 정리한다.
3. **통제 매핑**: 어느 증적이 어느 통제를 지원하는지 연결한다.
4. **내용 충족성 점검**: 요구된 정책·절차·수행·결과·조치가 문서에 존재하는지 확인한다.
5. **형식·시점 점검**: 버전, 시행일, 승인, 평가기간, 문서 유효성을 확인한다.
6. **증적 체인 점검**: 계획 → 수행 → 결과 → 조치 → 재확인의 흐름이 닫혀 있는지 본다.
7. **문서 간 정합성 점검**: 담당조직, 시스템 범위, 점검주기, 수치, 날짜, 버전이 일치하는지 대조한다.
8. **누락·보완 요청**: 부족한 문서와 수정할 지점을 담당부서에 전달한다.
9. **검토 이력 관리**: 누가 어떤 근거로 판정을 변경했는지 기록한다.
10. **보고서 작성**: 통제별 결과와 근거, 보완과제를 제출 가능한 형식으로 정리한다.

## 1.2 핵심 문제

| 문제 | 현재 영향 | 제품이 해결할 부분 |
|---|---|---|
| 반복성과 규모 | 통제 수 × 파일 수만큼 사람이 읽고 복사·대조 | 파일 구조화, 후보 매핑, 규칙 기반 1차 점검 |
| 검토자 편차 | 같은 문서도 검토자마다 결과가 달라짐 | 판정 규칙·근거·변경사유 표준화 |
| 근거 유실 | 결과만 남고 페이지·표·문단 위치가 사라짐 | 모든 결과에 원문 위치와 인용 부착 |
| 문서 간 불일치 | 버전·날짜·점검주기·수치 대조에 많은 시간 소요 | 정규화 사실과 교차문서 규칙으로 탐지 |
| 외부 서비스 사용 제한 | 민감한 구성도·계정·취약점 정보 외부 전송 불가 | 외부 송신이 없는 온프레미스 처리 |
| HWP 파싱 난이도 | 병합 셀·도형·결재란·각주 누락이 판정 오류로 이어짐 | 다중 파서·경고·렌더 검증·수동검토 전환 |
| 기준 개정과 권리 문제 | 기준 버전과 사용권한이 불명확한 자료가 혼재 | 기준팩 버전·권리·승인·서명 관리 |
| 자동화 불신 | AI가 결론만 내면 결국 원문을 다시 읽음 | 근거 우선, LLM 역할 제한, 사람 승인 |

## 1.3 사용자에게 가장 비싼 실패

오류 비용은 대칭이 아니다.

1. **미충족을 충족으로 제안**: 심사 직전 결함을 놓치므로 가장 위험하다.
2. **파서 누락을 증적 부재로 오인**: 시스템 결함이 조직의 미준수로 표시된다.
3. **근거 위치 오류**: 검토자가 시스템 전체를 불신하게 된다.
4. **충족을 미충족으로 제안**: 불필요한 보완 업무가 발생하지만 검토 단계에서 수정 가능하다.
5. **수동검토 과다**: 정확도는 높아 보여도 시간 단축이라는 제품 가치가 사라진다.

따라서 제품은 위험한 오탐을 최소화하고, 자신 없는 경우를 명시적으로 사람에게 넘기는 방향으로 설계한다.

## 1.4 왜 지금인가

- HWP/HWPX를 구조화된 중간표현과 provenance로 노출하는 오픈소스가 등장했다.
- 폐쇄망에서 운영 가능한 로컬 임베딩·LLM·벡터검색 런타임이 성숙했다.
- 컨테이너, SBOM, 이미지 서명, 오프라인 패키지 미러를 통해 공급망을 통제할 수 있다.
- 문서 기반 심사 준비 업무의 반복성이 높아, 완전 자동화가 아니더라도 후보 선별·교차점검·근거추적만으로 시간 절감 가능성이 있다.

## 1.5 사업 가설

> 파일럿 기관의 실제 증적 묶음에서 K-SecProof가 통제 후보 매핑, 문서 메타 점검, 정규화 가능한 교차문서 불일치, 누락 증적 목록을 근거와 함께 제시하면, 검토 품질을 낮추지 않고 총 검토시간을 30% 이상 줄일 수 있다.

이 가설은 단계 3 파일럿에서 검증하며, 달성하지 못하면 기능 확대보다 탐지 범위 축소·UI 개선·규칙 우선순위 재조정을 먼저 수행한다.

---

# 2. 제품 정의

## 2.1 한 줄 정의

폐쇄망에서 보안 증적 파일을 안전하게 구조화하고, 버전화된 보안 기준팩과 대조하여 통제별 근거·누락·불일치·추가검토 필요사항을 제시하며, 사람의 최종 검토 이력을 보존하는 **온프레미스 사전점검 시스템**.

## 2.2 가치 제안

| 사용자 | 핵심 가치 |
|---|---|
| 증적 담당자 | 어떤 파일을 보완해야 하는지와 부족한 항목을 빠르게 확인 |
| 검토자 | 통제별 근거 위치를 클릭해 원문을 즉시 확인하고 승인·변경 |
| 관리자 | 기준팩·모델·파서·규칙 버전과 감사이력을 재현 가능하게 관리 |
| 컨설팅 조직 | 반복적인 증적 분류·초벌 검토를 줄이고 전문가 판단에 집중 |
| 감사인·심사 대응자 | 결과가 어떤 문서·규칙·버전에서 나왔는지 검증 가능 |

## 2.3 제품 원칙

| 원칙 | 의미 | 설계 귀결 |
|---|---|---|
| 온프레미스 우선 | 증적과 프롬프트가 기관 경계를 넘지 않음 | 운영 외부 egress 차단, 오프라인 설치·업데이트 |
| 원본 불변 | 업로드한 원본을 시스템이 수정하지 않음 | 원본은 해시 봉인, 후속 산출물은 별도 객체로 저장 |
| 근거 추적 우선 | 모든 긍정·부정 제안이 근거 또는 누락 정의를 가짐 | 근거 없는 결과 저장 거부 |
| 결정적 규칙 우선 | 계산·날짜·버전·필수값은 코드로 처리 | 규칙 결과를 LLM이 덮어쓰지 못함 |
| LLM 최소권한 | LLM은 검색된 후보의 의미 비교만 수행 | 도구 호출·파일 접근·자유서술 금지 |
| 사람 최종결정 | 시스템 결과는 제안이며 공식 판정이 아님 | `검토승인` 전에는 최종보고서 상태가 `초안` |
| 불확실성 분리 | 증적 부족과 시스템 불확실성을 구분 | `verdict`와 `review_state`, `parse_state` 분리 |
| 재현성 | 동일 실행을 구성한 모든 버전을 기록 | 실행 매니페스트와 불변 산출물 저장 |
| 권리 우선 | 기준·코드·모델 이용권한을 확인 | 권리정보 없는 기준팩·모델 활성화 금지 |
| 안전한 실패 | 누락·오류를 조용히 무시하지 않음 | 경고 심각도와 수동검토 강제 정책 |

## 2.4 목표

| ID | 목표 | 성공 기준 |
|---|---|---|
| G-01 | 총 검토시간 단축 | 파일럿의 동일 범위 수작업 대비 30% 이상 감소 |
| G-02 | 근거 재현성 | 검토 가능한 결과의 locator·근거 연결률 100% |
| G-03 | 누락 증적 조기 식별 | 통제 증적묶음 평가 기준 재현율 85% 이상 |
| G-04 | 위험한 오탐 억제 | `미충족/부분충족 → 충족` 위험 오판율 2% 이하를 목표로 단계 0에서 기준 확정 |
| G-05 | 폐쇄망 완결성 | 설치·운영·분석·업데이트 검증이 외부망 없이 가능 |
| G-06 | 수동검토 효율 | 수동검토 전환율 25% 이하 또는 전환 건의 중앙 검토시간 2분 이하 |
| G-07 | 공급망 재현성 | 릴리스마다 SBOM·서명·해시 잠금·라이선스 보고서 100% 생성 |
| G-08 | 기준팩 거버넌스 | 활성 기준팩 100%에 출처·권리·승인·서명·버전 존재 |

## 2.5 비목표

- 공식 ISMS-P 인증 또는 국가기관 평가의 합격·불합격 확정
- 심사원·평가자의 전문판단 완전 대체
- 서버·네트워크·클라우드 설정의 실시간 기술진단
- 취약점 스캐닝, 침투테스트, 모의해킹
- DRM·암호 해제 우회
- 원본 문서 자동수정
- 외부 상용 LLM API 전송
- 전사 GRC·전자결재·자산관리 시스템의 전면 대체
- P0에서 다기관 SaaS 멀티테넌시 제공

## 2.6 P0 운영 가정

- 기관별 **단일 테넌트 인스턴스**를 기본으로 한다.
- 한 인스턴스 안에는 여러 `AssessmentProject`를 생성할 수 있다.
- 외부 인터넷 연결은 없다. 내부 DNS·NTP·LDAP 등 승인된 내부 서비스만 허용한다.
- P0에서 스캔 PDF는 OCR 없이 `OCR_REQUIRED` 상태로 분류한다.
- P0 기본 기준팩은 법령·고시와 독자 작성 규칙으로 구성하며, 제3자 해설서 원문을 포함하지 않는다.
- 국정원 등 이용제한 자료는 제품 기본 이미지에 포함하지 않는다.

---

# 3. 제품 범위와 평가 단위

## 3.1 AssessmentProject

모든 작업은 평가 프로젝트 단위로 수행한다.

| 필드 | 설명 |
|---|---|
| `project_id` | UUID |
| `name` | 평가 프로젝트명 |
| `organization_id` | 대상 기관 |
| `assessment_type` | ISMS-P 호환 / 기관 전용 / 복수 기준팩 |
| `scope_statement` | 대상 서비스·조직·시스템 범위 설명 |
| `assessment_period` | 시작일·종료일 |
| `criteria_pack_versions` | 고정된 기준팩 버전 목록 |
| `owners` | 담당자·검토자 |
| `data_classification` | 일반/내부/민감/기관정의 |
| `retention_policy_id` | 보존정책 |
| `status` | 준비/수집중/분석중/검토중/완료/보관/폐기예정 |

프로젝트 생성 후 기준팩 버전과 평가기간을 변경하면 기존 실행을 수정하지 않고 새 실행 또는 새 프로젝트 개정판을 만든다.

## 3.2 평가 단위 분리

기존의 `(통제 × 문서)` 하나만으로는 다수 증적이 하나의 통제를 함께 입증하는 상황을 표현하기 어렵다. 다음 세 단위를 분리한다.

1. **Evidence Relevance**: `(통제 × 증적 또는 구간)`이 관련 있는가.
2. **Control Assessment**: `(통제 × 프로젝트의 증적묶음)`이 요구사항을 얼마나 충족하는가.
3. **Finding**: 평가 과정에서 발견된 구체적인 문제·누락·모순·주의사항 1건.

예시:

- `접근권한 정기검토` 통제에 정책서, 권한대장, 검토결과보고서 3개가 연결된다.
- 세 문서가 함께 있어야 `ControlAssessment`가 충족 후보가 된다.
- 검토결과보고서의 승인 누락은 별도 `Finding`이다.
- 권한대장이 평가기간 밖이면 또 다른 `Finding`이다.

## 3.3 지원 포맷과 P0 한도

| 포맷 | P0 처리 | 주 파서 후보 | 비고 |
|---|---|---|---|
| HWP 5.x | 구조 파싱 | rhwp | 암호·DRM은 거부 |
| HWPX | 구조 파싱 | rhwp | kordoc 보조검증 |
| HWP 3.x | 제한 지원 | kordoc | 골든 코퍼스 통과 시 활성 |
| HWPML | 제한 지원 | kordoc | 사용량 확인 후 활성 |
| PDF 텍스트형 | 구조·텍스트 파싱 | kordoc/pdfjs 계층 | 저품질 감지 |
| PDF 스캔형 | 분류만 | 없음 | `OCR_REQUIRED`, P1에서 OCR |
| DOCX | 구조 파싱 | kordoc | 문단·표 locator |
| XLS/XLSX | 시트·셀 파싱 | kordoc | 수식 계산 결과를 신뢰하지 않고 저장값만 사용 |
| 이미지 | 분류만 | 없음 | P1 OCR |
| ZIP 묶음 | 안전 해제 | 자체 업로드 계층 | 중첩·폭탄 제한 |

초기 기본 한도는 단계 0 부하테스트에서 확정한다.

- 파일 1건 최대 200MB
- 프로젝트당 파일 1,000건
- 문서당 최대 1,500쪽 또는 시트 200개
- ZIP 중첩 2단계
- 비압축 총량 5GB
- 파서 단일 작업 최대 15분

한도 초과는 `LIMIT_EXCEEDED`로 실패하며 자동으로 제한을 늘리지 않는다.

---

# 4. 사용자와 권한

## 4.1 페르소나

### P-01 증적 담당자

- 담당 통제의 문서를 업로드·분류한다.
- 누락·형식 오류·보완요청을 확인하고 새 버전을 제출한다.
- 자신이 담당하는 프로젝트·통제 이외 자료는 볼 수 없다.

### P-02 검토자

- 시스템 제안을 근거와 함께 검토한다.
- 통제별 평가를 승인하거나 변경한다.
- 변경 시 사유와 근거를 남긴다.

### P-03 기준팩 작성자

- 권한이 확인된 출처를 기반으로 기준팩 초안을 작성한다.
- 통제·증적 요구·규칙 바인딩을 편집한다.
- 자신이 만든 버전을 직접 승인할 수 없다.

### P-04 기준팩 승인자

- 기준팩의 출처·권리·내용·테스트 결과를 검토한다.
- 전자서명 후 활성화한다.
- 기준팩 작성자와 분리한다.

### P-05 시스템 관리자

- 계정, 저장소, 배포 설정, 백업, 보존정책을 관리한다.
- 통제 판정을 변경할 수 없다.
- 기준팩 내용을 작성·승인하지 않는 것을 기본 정책으로 한다.

### P-06 보안감사자

- 감사로그·설정 변경·기준팩 승인·실행 매니페스트를 읽는다.
- 업무 데이터를 수정하지 않는다.

### P-07 외부 컨설턴트

- 기관이 허용한 프로젝트에 기간 제한 접근한다.
- 다운로드·반출 권한은 별도 승인 없이는 없다.

## 4.2 역할 기반 권한

| 기능 | 담당자 | 검토자 | 기준작성 | 기준승인 | 관리자 | 감사자 |
|---|---:|---:|---:|---:|---:|---:|
| 프로젝트 생성 | 조건부 | ✔ | ✘ | ✘ | ✔ | ✘ |
| 증적 업로드 | ✔ | ✔ | ✘ | ✘ | 조건부 | ✘ |
| 원본 다운로드 | 담당범위 | ✔ | ✘ | ✘ | 정책상 제한 | 감사승인 시 |
| 점검 실행 | ✔ | ✔ | ✘ | ✘ | 운영목적 | ✘ |
| 평가 조회 | 담당범위 | 전체 | 테스트 프로젝트 | 테스트 프로젝트 | 메타만 | 읽기 |
| 판정 승인·변경 | ✘ | ✔ | ✘ | ✘ | ✘ | ✘ |
| 기준팩 초안 작성 | ✘ | ✘ | ✔ | ✘ | ✘ | 읽기 |
| 기준팩 승인·활성화 | ✘ | ✘ | ✘ | ✔ | 배포만 | 읽기 |
| 계정·시스템 설정 | ✘ | ✘ | ✘ | ✘ | ✔ | 읽기 |
| 감사로그 조회 | 본인행위 | 프로젝트 | 기준관련 | 기준관련 | 시스템 | 전체 |
| 감사로그 수정 | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ |

## 4.3 권한 원칙

- 권한은 조직 역할과 프로젝트 ACL의 교집합으로 계산한다.
- 기준팩 작성과 승인은 동일 계정이 수행할 수 없다.
- 시스템 관리자는 DB에 직접 접속하더라도 애플리케이션 판정 이력을 합법적으로 덮어쓸 수 없어야 한다.
- 외부 컨설턴트 계정은 만료일을 필수로 갖고, 만료 후 자동 비활성화한다.
- 민감 프로젝트의 원본 다운로드는 별도 권한과 감사 이벤트를 요구한다.
- 관리자 긴급 접근은 break-glass 계정으로 분리하고 사유·승인·사용내역을 기록한다.

---

# 5. 핵심 도메인 모델

## 5.1 엔티티 개요

| 엔티티 | 역할 |
|---|---|
| `Organization` | 설치기관 또는 논리 조직 |
| `AssessmentProject` | 특정 범위·기간·기준팩으로 수행하는 평가 단위 |
| `CriteriaPack` | 버전화된 통제·증적요구·규칙 바인딩 묶음 |
| `Control` | 개별 통제 항목 |
| `Evidence` | 논리적 증적 항목 |
| `EvidenceVersion` | 실제 업로드 파일 버전과 SHA-256 |
| `ParseArtifact` | 특정 파서 버전의 원시 파싱 결과 |
| `DocumentIR` | 제품 표준 중간표현 |
| `ExtractedFact` | IR에서 결정적으로 추출·정규화한 날짜·버전·승인 등 사실 |
| `EvidenceLink` | 통제와 증적 구간의 관련성 연결 |
| `AssessmentRun` | 고정된 입력·기준·소프트웨어 버전의 실행 |
| `ControlAssessment` | 통제별 증적묶음 평가 결과 |
| `Finding` | 구체적인 문제·누락·모순·주의사항 |
| `ReviewDecision` | 사람이 승인·변경한 결정 |
| `ExecutionManifest` | 재현에 필요한 모든 버전·해시 |
| `Report` | 출력 보고서와 무결성 해시 |
| `AuditEvent` | 사용자·시스템 행위 이력 |

## 5.2 Evidence와 EvidenceVersion

`Evidence`는 “2026년 상반기 접근권한 검토 결과” 같은 논리 항목이고, `EvidenceVersion`은 실제 파일 버전이다.

```text
Evidence
 ├─ v1: 접근권한점검결과_초안.hwpx   SHA-A   제출 2026-06-20
 ├─ v2: 접근권한점검결과_결재완료.hwpx SHA-B   제출 2026-06-24
 └─ v3: 접근권한점검결과_보완.hwpx   SHA-C   제출 2026-06-28
```

이 구조로 원본 교체가 아닌 버전 추가를 구현한다. 완료된 과거 실행은 당시 사용한 `EvidenceVersion`을 계속 참조한다.

## 5.3 ControlAssessment와 Finding 분리

### ControlAssessment

| 필드 | 설명 |
|---|---|
| `assessment_id` | UUID |
| `run_id` | 실행 참조 |
| `control_id` | 통제 참조 |
| `applicability` | 적용/비적용/범위밖/미결정 |
| `verdict` | 충족/부분충족/미충족/판단불가 |
| `review_state` | 시스템제안/수동검토필수/검토승인/검토변경 |
| `evidence_link_ids` | 사용된 증적 근거 목록 |
| `finding_ids` | 관련 Finding |
| `decision_confidence` | 계산된 신뢰도 |
| `review_decision_id` | 최종 사람 결정 |

### Finding

Finding은 판정 자체가 아니라 구체적인 관찰이다.

| 유형 | 예시 |
|---|---|
| `MISSING_EVIDENCE` | 정기 권한검토 결과보고서 미제출 |
| `MISSING_FIELD` | 시행일을 찾을 수 없음 |
| `OUT_OF_PERIOD` | 증적 작성일이 평가기간 밖 |
| `UNAPPROVED_DOCUMENT` | 결재 완료 흔적 없음 |
| `VERSION_MISMATCH` | 표지 버전과 개정이력 버전 불일치 |
| `CROSS_DOCUMENT_CONFLICT` | 정책 주기와 실제 수행 간격 불일치 |
| `PARSER_WARNING` | 도형 텍스트 일부를 파싱하지 못함 |
| `OCR_REQUIRED` | 스캔 문서라 자동 판독 불가 |
| `SEMANTIC_AMBIGUITY` | 근거 구간의 의미가 통제 요구와 모호함 |
| `SENSITIVE_DATA_EXPOSURE` | 보고서 반출 전 확인이 필요한 민감정보 후보 |

## 5.4 적용성(Applicability)

통제가 조직 범위에 적용되지 않을 수 있으므로 판정과 별도로 관리한다.

| 값 | 의미 | 요구사항 |
|---|---|---|
| `APPLICABLE` | 평가 범위에 적용 | 일반 평가 진행 |
| `NOT_APPLICABLE` | 정당한 사유로 미적용 | 사유·승인·근거 필수 |
| `OUT_OF_SCOPE` | 프로젝트 범위 밖 | 범위 정의 참조 필수 |
| `UNDECIDED` | 적용 여부 미정 | 최종보고서 완료 불가 |

시스템은 `NOT_APPLICABLE`을 자동으로 확정하지 않는다. 사람이 사유를 승인해야 한다.

## 5.5 상태 축 분리

### ParseState

```text
QUEUED → SCANNING → PARSING → PARSED
                    ├→ OCR_REQUIRED
                    ├→ PASSWORD_REQUIRED
                    ├→ DRM_BLOCKED
                    ├→ MANUAL_EXTRACTION_REQUIRED
                    └→ FAILED
```

### Verdict

```text
COMPLIANT / PARTIAL / NON_COMPLIANT / UNDETERMINED
```

### ReviewState

```text
SYSTEM_PROPOSED
MANUAL_REVIEW_REQUIRED
REVIEW_APPROVED
REVIEW_OVERRIDDEN
```

`SYSTEM_PROPOSED`는 “자동확정”을 뜻하지 않는다. 시스템 내부 규칙이 충분한 근거를 찾았다는 뜻이며, 공식 또는 최종 보고서에는 검토자의 승인 여부가 별도로 표시된다.

## 5.6 불변식

1. `COMPLIANT`는 최소 1개 이상의 유효한 `EvidenceLink`와 근거 locator를 가져야 한다.
2. `PARTIAL`은 긍정 근거와 최소 1개 이상의 gap Finding을 함께 가져야 한다.
3. `NON_COMPLIANT`는 누락 요구사항 또는 부정 근거가 있어야 한다.
4. `UNDETERMINED`는 판단불가 사유 코드를 가져야 한다.
5. `NOT_APPLICABLE`은 검토자 승인과 사유 근거가 없으면 완료 상태가 될 수 없다.
6. 심각도 `ERROR` 이상의 파서 경고가 연결된 통제는 `SYSTEM_PROPOSED` 상태를 가질 수 없다.
7. 완료된 실행의 입력 해시·기준팩·규칙·파서·모델·프롬프트 버전은 변경할 수 없다.
8. 사람의 판정 변경은 기존 값을 덮어쓰지 않고 `ReviewDecision`을 추가한다.
9. 원본 파일은 수정하지 않으며, 삭제도 보존정책·승인·감사기록에 의해 수행한다.

---

# 6. 사용자 흐름과 화면 요구사항

## 6.1 전체 사용자 여정

```text
로그인
  → 평가 프로젝트 생성·범위 확정
  → 기준팩 버전 선택·고정
  → 증적 업로드·인벤토리 확인
  → 안전검사·파싱·교차검증
  → 통제 후보 매핑
  → 규칙·의미 점검 실행
  → 통제별 결과 및 Finding 검토
  → 보완요청·새 증적 버전 제출
  → 재실행 또는 선택 재평가
  → 검토자 승인
  → 보고서 생성·서명·보관
```

## 6.2 화면 목록

| 화면 ID | 화면 | 주요 사용자 | 핵심 기능 |
|---|---|---|---|
| UI-01 | 로그인·기관 선택 | 전체 | 인증, 세션, 보안고지 |
| UI-02 | 대시보드 | 전체 | 프로젝트·실행·보완현황 요약 |
| UI-03 | 프로젝트 생성·범위 | 담당자/검토자 | 기간, 범위, 기준팩, 담당자 설정 |
| UI-04 | 증적 인벤토리 | 담당자 | 업로드, 버전, 상태, 분류, 중복 확인 |
| UI-05 | 분석 실행 현황 | 담당자/검토자 | 단계별 진행률, 실패·재시도 |
| UI-06 | 통제 매트릭스 | 담당자/검토자 | 통제별 판정·증적·Finding 현황 |
| UI-07 | 통제 상세·근거 뷰어 | 검토자 | 원문 하이라이트, 근거·규칙·모델 정보 |
| UI-08 | Finding 검토함 | 검토자 | 일괄 필터, 승인, 변경, 보완요청 |
| UI-09 | 보완요청 관리 | 담당자/검토자 | 요청·답변·재제출·마감일 |
| UI-10 | 보고서 | 검토자 | 범위·상태·근거·미해결 항목 출력 |
| UI-11 | 기준팩 관리 | 기준작성/승인 | 작성, 권리검증, 테스트, 승인, 서명 |
| UI-12 | 사용자·권한 | 관리자 | 계정, 역할, 프로젝트 ACL |
| UI-13 | 시스템·모델·파서 | 관리자 | 버전, 해시, 상태, 오프라인 업데이트 |
| UI-14 | 감사·무결성 | 감사자 | 이벤트 검색, 체인 검증, 내보내기 |
| UI-15 | 운영 진단 | 관리자 | 용량, 큐, 실패, 백업, 라이선스 상태 |

## 6.3 프로젝트 생성 흐름

1. 프로젝트명과 평가 유형을 선택한다.
2. 평가기간과 범위 설명을 입력한다.
3. 대상 조직·서비스·시스템을 등록하거나 파일에서 가져온다.
4. 활성화 가능한 기준팩 목록에서 정확한 버전을 선택한다.
5. 권리 또는 승인 제한이 있는 기준팩은 권한 없는 사용자에게 표시하지 않는다.
6. 담당자와 검토자를 배정한다.
7. 데이터 분류와 보존정책을 선택한다.
8. 시스템은 프로젝트 생성 전 다음 오류를 검사한다.
   - 평가기간 시작일 > 종료일
   - 승인되지 않은 기준팩
   - 기준팩 간 통제 ID 충돌
   - 검토자 미배정
   - 보존정책 미설정
9. 프로젝트 생성 이벤트와 설정 스냅샷을 감사로그에 기록한다.

## 6.4 증적 업로드 흐름

1. 사용자는 파일, 폴더 또는 ZIP을 드래그해 업로드한다.
2. 업로드 전 UI는 허용 포맷·최대 크기·DRM 제한을 안내한다.
3. 서버는 임시 격리영역에 저장하고 SHA-256을 계산한다.
4. 동일 해시가 같은 프로젝트에 있으면 중복 파일임을 표시한다.
5. 동일 해시가 다른 프로젝트에 있더라도 접근권한을 공유하지 않으며 객체 중복제거 정책에 따라 내부 참조만 재사용할 수 있다.
6. AV·구조검사를 통과하기 전 원본은 일반 저장소로 이동하지 않는다.
7. 사용자는 논리 증적명, 증적 유형, 담당 통제 후보, 보안등급, 설명을 입력할 수 있다.
8. 자동 분류 결과는 제안으로 표시되며 사용자가 수정할 수 있다.
9. 새 파일이 기존 `Evidence`의 개정본이면 새 `EvidenceVersion`으로 연결한다.
10. 이전 버전은 삭제하지 않고 비활성·대체 상태로 남긴다.

## 6.5 분석 실행 흐름

- 전체 프로젝트 실행과 선택 통제 재실행을 지원한다.
- 실행 시작 전에 입력 파일, 기준팩, 규칙, 모델, 파서 버전을 미리 보여준다.
- 동일 입력과 동일 실행 매니페스트가 완료된 경우 캐시 재사용 여부를 표시한다.
- 분석 단계별 진행률은 다음과 같이 분리한다.

```text
안전검사
파싱
파서 교차검증
IR 정규화
Fact 추출
통제 후보 매핑
규칙 평가
RAG 검색
LLM 의미검사
결과 집계
보고서 인덱스 생성
```

- 사용자는 실행을 취소할 수 있다. 취소된 실행은 삭제하지 않고 `CANCELLED` 상태로 기록한다.
- 재시도는 실패 단계부터 가능하되, 입력 또는 버전이 바뀌면 새 실행으로 생성한다.

## 6.6 통제 매트릭스

기본 컬럼:

| 컬럼 | 설명 |
|---|---|
| 통제 ID·명칭 | 기준팩의 통제 |
| 적용성 | 적용/비적용/범위밖/미결정 |
| 시스템 제안 | 충족/부분/미충족/판단불가 |
| 검토 상태 | 수동검토필수/승인/변경 |
| 연결 증적 수 | EvidenceLink 수 |
| 주요 Finding | 가장 높은 심각도 1~3건 |
| 근거 품질 | locator·인용·파서 신뢰도 |
| 담당자 | 보완 책임자 |
| 마지막 변경 | 시각·사용자 |

필터:

- 수동검토필수
- 위험한 충족 후보
- 누락 증적
- 파서 경고
- 평가기간 밖
- 미승인 문서
- 근거 없음
- 보완기한 초과
- 검토자 변경 판정

## 6.7 원문 근거 뷰어

- 좌측: 문서 목록과 버전
- 중앙: 렌더된 페이지 또는 표·문단 구조
- 우측: 통제 요구, 적용 규칙, Finding, 검토 결정
- locator를 기준으로 문단·셀·페이지 영역을 하이라이트한다.
- HWP/HWPX의 페이지가 렌더 버전에 따라 달라질 수 있으므로 섹션·문단·표 셀 주소를 기본 식별자로 사용한다.
- 렌더 실패 시 구조화 텍스트 뷰어로 폴백한다.
- 원문 인용과 정규화값을 구분해 표시한다.
- OCR 텍스트는 원문과 다른 색상·배지로 표시하고 OCR 신뢰도를 노출한다.
- 문서 안 하이퍼링크·스크립트·외부 리소스는 실행하지 않는다.

## 6.8 검토 흐름

검토자는 각 ControlAssessment에 대해 다음 작업을 할 수 있다.

- 시스템 제안 승인
- 다른 판정으로 변경
- 적용성 변경
- 근거 추가·제외
- Finding의 심각도·설명 수정
- 보완요청 발행
- 검토 보류

판정 변경에는 다음이 필수다.

- 변경 사유 코드
- 자유 사유 또는 표준 사유
- 변경에 사용한 근거
- 변경자와 시각

표준 사유 예:

```text
PARSER_FALSE_NEGATIVE
EVIDENCE_CONTEXT_MISREAD
CONTROL_INTERPRETATION
OUT_OF_SCOPE
DUPLICATE_FINDING
ADDITIONAL_EVIDENCE
ORGANIZATION_EXCEPTION
OTHER
```

## 6.9 보완요청 흐름

- Finding 또는 통제에서 보완요청을 생성한다.
- 요청에는 담당자, 기한, 요청내용, 요구 증적 유형, 관련 근거를 포함한다.
- 담당자는 답변과 새 EvidenceVersion을 제출한다.
- 검토자는 요청을 `해결/부분해결/미해결/취소` 처리한다.
- 해결 후 영향을 받는 통제만 선택 재평가한다.
- 보완요청과 판정 이력은 보고서에 포함 여부를 선택할 수 있다.

## 6.10 보고서 생성 흐름

보고서 생성 전 시스템은 다음을 검사한다.

- 미결정 적용성 존재 여부
- 수동검토필수 미처리 건수
- 검토자 미승인 통제 수
- 기준팩·실행 매니페스트 무결성
- 보고서 포함 데이터의 권한
- 민감정보 후보

미해결 항목이 있어도 초안 보고서는 생성할 수 있으나, 표지와 요약에 미해결 수를 강제 표시한다.

---

# 7. 기능 요구사항

## 7.1 프로젝트·범위 관리

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-PRJ-001 | P0 | 프로젝트 생성·수정·보관 | 필수 필드와 상태 전이 검증 |
| FR-PRJ-002 | P0 | 평가기간 고정 | 실행 시작 후 변경 시 새 실행 필요 |
| FR-PRJ-003 | P0 | 대상 범위 설명·자산 목록 | 통제 applicability 판단에 참조 가능 |
| FR-PRJ-004 | P0 | 프로젝트별 담당자·검토자 | 최소 검토자 1명 필수 |
| FR-PRJ-005 | P0 | 기준팩 버전 고정 | 실행 매니페스트에 exact version·hash 저장 |
| FR-PRJ-006 | P0 | 데이터 분류·보존정책 | 미설정 시 프로젝트 시작 불가 |
| FR-PRJ-007 | P1 | 프로젝트 템플릿 | 반복 심사 범위 복제 가능 |
| FR-PRJ-008 | P1 | 이전 프로젝트와 차분 | 새·변경·삭제 증적과 판정 차이 표시 |

## 7.2 파일 반입·안전검사

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-UP-001 | P0 | 파일·ZIP 업로드 | 지원 한도 내 정상 업로드 |
| FR-UP-002 | P0 | 매직바이트 포맷 검증 | 확장자 위장 파일 거부·분류 |
| FR-UP-003 | P0 | SHA-256 계산·중복감지 | 동일 바이트에 동일 해시 |
| FR-UP-004 | P0 | AV 검사 | 탐지 파일 격리·파이프라인 중단 |
| FR-UP-005 | P0 | ZIP bomb·경로순회·DTD 검사 | 공격 코퍼스 전부 차단 |
| FR-UP-006 | P0 | 암호·DRM 상태 분류 | `PASSWORD_REQUIRED`/`DRM_BLOCKED` 구분 |
| FR-UP-007 | P0 | 임시영역 자동정리 | 실패·취소 파일이 정책시간 후 제거 |
| FR-UP-008 | P0 | 원본 불변·해시 봉인 | 저장 후 해시 재검증 통과 |
| FR-UP-009 | P0 | EvidenceVersion 연결 | 새 개정본이 과거 버전을 덮어쓰지 않음 |
| FR-UP-010 | P1 | 대용량 분할 업로드 | 중단 후 재개·최종 해시 검증 |

## 7.3 문서 파싱

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-PAR-001 | P0 | HWP/HWPX 구조 파싱 | 포맷별 골든 코퍼스 목표 달성 |
| FR-PAR-002 | P0 | PDF/DOCX/XLS/XLSX 파싱 | 문단·표·셀 구조와 locator 생성 |
| FR-PAR-003 | P0 | 병합·중첩 표 보존 | span·좌표 conformance 통과 |
| FR-PAR-004 | P0 | 도형·텍스트박스 추출 | 지원 실패 시 경고를 반드시 생성 |
| FR-PAR-005 | P0 | 각주·미주·머리말·꼬리말 | IR 필수 표현 대상에 보존 |
| FR-PAR-006 | P0 | 저품질 PDF 감지 | 페이지별 품질 신호와 OCR 필요 표시 |
| FR-PAR-007 | P0 | 스캔 PDF 분류 | OCR을 실행하지 않고 `OCR_REQUIRED` |
| FR-PAR-008 | P0 | 파싱 경고 심각도 | INFO/WARN/ERROR/FATAL 분류 |
| FR-PAR-009 | P0 | 파서 버전 기록 | ParseArtifact에 커밋·패키지 해시 포함 |
| FR-PAR-010 | P0 | 결정성 | 동일 입력·버전에서 canonical IR hash 동일 |
| FR-PAR-011 | P0 | 리소스 상한 | 시간·메모리 초과 시 안전 종료 |
| FR-PAR-012 | P1 | 내부 OCR | 오프라인 모델·라이선스 승인 후 활성 |
| FR-PAR-013 | P1 | 렌더 교차검증 | 구조추출과 페이지 이미지의 핵심 앵커 비교 |

## 7.4 파서 교차검증

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-XP-001 | P0 | HWP/HWPX 이중 파싱 | rhwp 주·kordoc 보조를 adapter로 격리 |
| FR-XP-002 | P0 | 정규화 텍스트 커버리지 비교 | 임계 초과 차이를 탐지 |
| FR-XP-003 | P0 | 표 fingerprint 비교 | 표 수·행열·span 차이 탐지 |
| FR-XP-004 | P0 | 핵심 anchor 비교 | 버전·날짜·결재표현 차이 탐지 |
| FR-XP-005 | P0 | 불일치 강제 전환 | ERROR 차이는 관련 평가를 수동검토필수로 변경 |
| FR-XP-006 | P0 | 불일치 설명 | 어떤 블록·필드가 다른지 표시 |
| FR-XP-007 | P1 | 위험 기반 shadow parse | 안정 문서는 표본검증, 고위험 문서는 전수 이중파싱 |

교차검증은 단순 문자수 비교만 사용하지 않는다. 다음 지표를 결합한다.

```text
normalized_token_recall
paragraph_alignment_rate
table_structure_match
critical_anchor_match
warning_severity
render_text_coverage
```

## 7.5 DocumentIR·Fact 생성

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-IR-001 | P0 | DocumentIR v1.1 JSON 생성 | JSON Schema 검증 통과 |
| FR-IR-002 | P0 | 모든 블록 provenance | source parser·locator·source hash 존재 |
| FR-IR-003 | P0 | canonical 직렬화 | 키 정렬·Unicode·숫자 규칙으로 동일 hash |
| FR-IR-004 | P0 | 원문과 정규화 텍스트 분리 | `raw_text` 보존, `normalized_text` 별도 |
| FR-IR-005 | P0 | Fact 추출 | 날짜·버전·승인·주기·수치 스키마 생성 |
| FR-IR-006 | P0 | Fact 근거 연결 | 모든 Fact에 source span·extractor version |
| FR-IR-007 | P0 | 추정값 표시 | 명시값과 추론값을 구분 |
| FR-IR-008 | P1 | 엔티티 별칭 | 조직·시스템·담당자 정규화 |

## 7.6 기준팩

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-CRT-001 | P0 | 기본 ISMS-P 호환 기준팩 | 공개 법령·고시와 독자 작성 규칙만으로 동작 |
| FR-CRT-002 | P0 | 제한 기준팩 분리 | 기본 이미지에 미포함, 기관 로컬 등록 |
| FR-CRT-003 | P0 | 권리 매니페스트 | 출처·라이선스·허가문서·사용범위 필수 |
| FR-CRT-004 | P0 | 작성·승인 분리 | 동일 사용자의 self-approval 차단 |
| FR-CRT-005 | P0 | JSON Schema 검증 | 형식 오류 팩 등록 거부 |
| FR-CRT-006 | P0 | 서명·해시 | 활성화 전 검증, 변조 시 비활성 |
| FR-CRT-007 | P0 | 버전 불변 | 활성 버전 수정 불가, 새 버전 생성 |
| FR-CRT-008 | P0 | 호환성 검사 | IR·rule engine 최소버전 확인 |
| FR-CRT-009 | P0 | 테스트 번들 | 통제별 positive/negative/edge fixture 필수 |
| FR-CRT-010 | P0 | 생명주기 | Draft/Review/Approved/Active/Retired/Revoked/Archived |
| FR-CRT-011 | P0 | 권리 만료·철회 | 만료 시 신규 실행 차단, 과거 실행은 정책에 따라 보존 |
| FR-CRT-012 | P1 | 기준팩 diff | 통제·규칙·증적요구 변경 비교 |
| FR-CRT-013 | P1 | 다중 기준 crosswalk | 중복 증적 재사용 후보 표시 |

## 7.7 통제 매핑

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-MAP-001 | P0 | 증적 유형 분류 | 규칙·메타·사용자 입력 결합 |
| FR-MAP-002 | P0 | 통제 후보 검색 | 키워드·Fact·벡터 하이브리드 |
| FR-MAP-003 | P0 | EvidenceLink 생성 | 통제·증적·구간·근거유형·점수 저장 |
| FR-MAP-004 | P0 | 사용자 수정 | 링크 추가·제외·잠금 가능 |
| FR-MAP-005 | P0 | 잠금 링크 보호 | 사람이 확정한 링크를 재실행이 삭제하지 않음 |
| FR-MAP-006 | P0 | 근거 없는 연결 금지 | 최소 1개 locator 또는 증적 전체 사유 필요 |
| FR-MAP-007 | P1 | 증적 체인 | 정책→절차→수행→결과→조치 관계 표현 |

## 7.8 규칙 평가

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-RUL-001 | P0 | 안전한 선언형 DSL | 임의 코드·셸·네트워크 호출 불가 |
| FR-RUL-002 | P0 | 규칙 스키마 검증 | 타입·연산자·참조 오류 등록 차단 |
| FR-RUL-003 | P0 | 결정성 | 같은 IR·Fact·pack에서 결과 hash 동일 |
| FR-RUL-004 | P0 | 근거 포함 출력 | rule result마다 Fact·locator 참조 |
| FR-RUL-005 | P0 | 규칙 우선순위·충돌 | 명시된 aggregation policy 적용 |
| FR-RUL-006 | P0 | 단위테스트 | 모든 활성 규칙에 fixture 3종 이상 |
| FR-RUL-007 | P0 | 실행 추적 | 입력·출력·버전·시간·오류 기록 |
| FR-RUL-008 | P1 | 조직별 예외 | 승인·만료가 있는 exception rule |

## 7.9 로컬 LLM·RAG

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-AI-001 | P0 | LLM 비활성 모드 | 규칙 결과만으로 전체 파이프라인 완료 |
| FR-AI-002 | P0 | 후보 구간 한정 입력 | 원문 전체·다른 프로젝트 데이터 미투입 |
| FR-AI-003 | P0 | 구조화 출력 | JSON Schema 미준수 출력 폐기 |
| FR-AI-004 | P0 | exact quote 검증 | 인용이 IR에 없으면 결과 사용 금지 |
| FR-AI-005 | P0 | supporting span ID | 자유 인용 대신 IR span ID 반환 |
| FR-AI-006 | P0 | 프롬프트 인젝션 방어 | 문서 지시문을 명령으로 실행하지 않음 |
| FR-AI-007 | P0 | 모델·프롬프트 버전 | 가중치·runtime·prompt hash 기록 |
| FR-AI-008 | P0 | 신뢰도 외부 계산 | 모델 자기평가 점수를 최종 신뢰도로 사용하지 않음 |
| FR-AI-009 | P0 | 불확실성 전환 | 임계 미달·근거충돌 시 수동검토필수 |
| FR-AI-010 | P1 | 모델 A/B 평가 | 동일 평가셋에서 품질·속도 비교 |

## 7.10 평가 집계·검토

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-ASM-001 | P0 | 통제별 ControlAssessment | EvidenceLink와 Finding을 집계 |
| FR-ASM-002 | P0 | 적용성 관리 | 비적용 사유·검토승인 필수 |
| FR-ASM-003 | P0 | 위험한 충족 방지 | ERROR 파서경고·필수증적 누락 시 COMPLIANT 금지 |
| FR-ASM-004 | P0 | 사람 승인·변경 | 변경 전후와 사유를 불변 이력으로 저장 |
| FR-ASM-005 | P0 | 보완요청 | Finding 기반 요청·답변·재제출 |
| FR-ASM-006 | P0 | 선택 재평가 | 영향 통제만 새 run segment로 재실행 |
| FR-ASM-007 | P1 | 일괄검토 | 동일 규칙·원인의 건을 조건부 일괄 처리 |

## 7.11 보고서·내보내기

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-RPT-001 | P0 | PDF/HTML/JSON 출력 | 동일 실행에서 내용 일치 |
| FR-RPT-002 | P0 | 강제 면책문구 | UI·설정으로 제거 불가 |
| FR-RPT-003 | P0 | 실행 매니페스트 포함 | 기준팩·규칙·모델·파서 버전 |
| FR-RPT-004 | P0 | 근거 참조 | 문서명·버전·locator·인용 |
| FR-RPT-005 | P0 | 미해결 항목 표시 | 수동검토·미결정 applicability 수 강제 |
| FR-RPT-006 | P0 | 보고서 해시·서명 | 생성 후 SHA-256과 서버서명 저장 |
| FR-RPT-007 | P0 | 민감정보 경고 | 반출 전 후보 확인 체크 |
| FR-RPT-008 | P1 | CSV·외부 API | 구조화 통제·Finding 내보내기 |
| FR-RPT-009 | P2 | HWPX 기관양식 | 별도 쓰기 모듈·라이선스 검토 후 제공 |

## 7.12 감사·관리

| ID | 우선순위 | 요구사항 | 수용 기준 |
|---|---|---|---|
| FR-AUD-001 | P0 | 주요 행위 감사 | §14 감사 이벤트 전부 기록 |
| FR-AUD-002 | P0 | append-only | 앱 DB 계정에 UPDATE/DELETE 권한 없음 |
| FR-AUD-003 | P0 | 서명 체크포인트 | DB 관리자 변조도 탐지할 외부/별도 키 서명 |
| FR-AUD-004 | P0 | 무결성 검증 | 주기 작업과 수동 검증 지원 |
| FR-AUD-005 | P0 | 검색·내보내기 | 기간·사용자·프로젝트·행위 필터 |
| FR-ADM-001 | P0 | 사용자·역할 관리 | RBAC·프로젝트 ACL 적용 |
| FR-ADM-002 | P0 | 파서·모델 레지스트리 | 버전·해시·라이선스·활성상태 |
| FR-ADM-003 | P0 | 보존·파기 정책 | 프로젝트별 적용·파기증명 |
| FR-ADM-004 | P0 | 오프라인 업데이트 | 서명·호환성·롤백 검증 |

---

# 8. Canonical DocumentIR v1.1

## 8.1 목적

DocumentIR은 파서별 출력 차이를 제품 내부에서 격리하고 규칙·검색·뷰어·보고서가 동일한 계약을 사용하게 하는 핵심 데이터 모델이다. 파서 출력 원문을 그대로 규칙엔진에 전달하지 않는다.

## 8.2 설계 원칙

- **포맷 독립적**이되 원본 포맷 locator를 잃지 않는다.
- **의미 추론 전 단계**다. “시행일” 같은 의미 분류는 Fact 계층에서 수행한다.
- 원문 `raw_text`와 검색·비교용 `normalized_text`를 분리한다.
- 문서 읽기 순서를 명시적으로 보존한다.
- 누락·복구·불확실성을 `warning`과 `confidence`로 노출한다.
- 같은 입력·파서 버전은 동일한 canonical JSON hash를 생성한다.
- 원본 바이너리는 IR에 base64로 넣지 않고 별도 Object Store 참조로 둔다.

## 8.3 최상위 스키마

```json
{
  "schema_version": "1.1.0",
  "document_id": "uuid",
  "evidence_version_id": "uuid",
  "source": {
    "file_name": "정보보호지침.hwpx",
    "mime_type": "application/hwp+zip",
    "file_type": "hwpx",
    "sha256": "...",
    "size_bytes": 123456,
    "ingested_at": "2026-08-02T00:00:00Z"
  },
  "parser": {
    "adapter_id": "rhwp-adapter",
    "package_version": "0.x",
    "upstream_commit": "...",
    "artifact_sha256": "...",
    "options_hash": "..."
  },
  "metadata": {},
  "sections": [],
  "blocks": [],
  "assets": [],
  "warnings": [],
  "statistics": {},
  "canonical_hash": "..."
}
```

## 8.4 Block 공통 필드

| 필드 | 타입 | 설명 |
|---|---|---|
| `block_id` | UUID 또는 결정적 ID | 문서 내 고유 |
| `kind` | enum | paragraph/heading/list/table/shape_text/image/footnote/endnote/header/footer/page_break/unknown |
| `order` | integer | 전역 읽기 순서 |
| `raw_text` | string | 원문 추출 텍스트 |
| `normalized_text` | string | NFC·공백 정규화 텍스트 |
| `children` | ID[] | 중첩 구조 |
| `parent_id` | ID/null | 부모 블록 |
| `style` | object | 굵기·크기·스타일 등 파서가 제공하는 범위 |
| `locator` | object | 원본 위치 |
| `provenance` | object | 파서·추출 경로·신뢰도 |
| `flags` | string[] | hidden/ocr/shape/recovered 등 |

## 8.5 Locator

```json
{
  "format": "hwpx",
  "section_index": 2,
  "paragraph_index": 41,
  "block_order": 87,
  "char_range": {"start": 120, "end": 186},
  "table": {"table_index": 3, "row": 5, "col": 2, "row_span": 1, "col_span": 2},
  "page": {"number": 7, "is_hint": true},
  "bbox": {"x": 0.12, "y": 0.44, "width": 0.61, "height": 0.05, "unit": "ratio"},
  "sheet": null,
  "source_path": "Contents/section2.xml"
}
```

포맷별 최소 locator:

| 포맷 | 최소 locator |
|---|---|
| HWP/HWPX | section + paragraph 또는 table cell |
| PDF | page + bbox 또는 page + text index |
| DOCX | paragraph index 또는 table cell + XML part |
| XLS/XLSX | sheet + cell/range |
| 이미지 OCR | page/image + bbox + OCR line ID |

## 8.6 표 스키마

```json
{
  "kind": "table",
  "table": {
    "rows": 6,
    "cols": 4,
    "caption_block_ids": [],
    "cells": [
      {
        "cell_id": "...",
        "row": 0,
        "col": 0,
        "row_span": 2,
        "col_span": 1,
        "block_ids": ["..."],
        "raw_text": "구분",
        "normalized_text": "구분",
        "is_header": true
      }
    ]
  }
}
```

- 병합 셀은 시작 셀 1개만 실체를 갖고 span으로 표현한다.
- 병합으로 덮인 좌표의 접근 결과는 시작 셀 참조를 반환한다.
- 중첩 표는 셀의 `block_ids` 안에 table block을 포함한다.
- 빈 셀과 누락 셀을 구분한다.
- 표 행·열 계산 실패는 조용히 보정하지 않고 warning을 생성한다.

## 8.7 도형·텍스트박스

- 도형의 텍스트를 `shape_text` block으로 표현한다.
- 문서 내 anchor paragraph와 z-order를 가능한 범위에서 기록한다.
- 결재란이 이미지로만 존재하면 `image` block과 `OCR_REQUIRED` flag를 생성한다.
- 파서가 도형 내용을 지원하지 않으면 `UNSUPPORTED_SHAPE_TEXT` warning을 남긴다.

## 8.8 Warning 스키마

| 필드 | 설명 |
|---|---|
| `warning_id` | 고유 ID |
| `code` | 구조화 코드 |
| `severity` | INFO/WARN/ERROR/FATAL |
| `message` | 사용자용 설명 |
| `locator` | 관련 위치 |
| `affected_block_ids` | 영향 블록 |
| `recoverable` | 재시도·대체파서 가능 여부 |
| `review_policy` | NONE/DOCUMENT_REVIEW/CONTROL_REVIEW/RUN_BLOCK |

대표 코드:

```text
UNSUPPORTED_ELEMENT
TRUNCATED_TABLE
MALFORMED_XML_RECOVERED
LENIENT_CONTAINER_RECOVERY
HIDDEN_TEXT_FILTERED
OCR_REQUIRED
OCR_LOW_CONFIDENCE
IMAGE_TEXT_NOT_EXTRACTED
SHAPE_TEXT_NOT_EXTRACTED
PAGE_MAPPING_APPROXIMATE
PARSER_OUTPUT_DIVERGENCE
PARTIAL_PARSE
```

## 8.9 정규화 규칙

`normalized_text`는 검색과 deterministic diff를 위한 값이며 원문 인용으로 사용하지 않는다.

- Unicode NFC
- CRLF/CR → LF
- 연속 공백 정규화
- 전각 콜론·괄호 등 비교용 표준화는 별도 comparison view에서만 수행
- 한글·영문 대소문자 변환은 원문에 적용하지 않음
- 제로폭·제어문자는 제거 여부와 위치를 warning에 기록
- 날짜·수치의 의미 정규화는 Fact 계층에서 수행

## 8.10 Canonical serialization

- UTF-8, BOM 없음
- JSON key lexicographic sort
- timestamp는 UTC ISO 8601
- floating point는 정해진 소수 자릿수
- 배열 순서는 문서 order 또는 명시적 정렬키
- `canonical_hash` 계산 시 자기 필드는 제외
- 생성 시각처럼 재실행마다 달라지는 필드는 IR 본문에서 제외하고 ParseArtifact 메타에 저장

## 8.11 ParserAdapter 계약

```python
class ParserAdapter(Protocol):
    adapter_id: str
    adapter_version: str

    def supports(self, detected_type: str) -> bool: ...
    def parse(self, source_path: str, options: ParseOptions) -> ParseArtifact: ...
    def to_document_ir(self, artifact: ParseArtifact) -> DocumentIR: ...
    def render_page(self, source_path: str, page_or_section: int) -> RenderArtifact | None: ...
    def health(self) -> AdapterHealth: ...
```

필수 조건:

- 네트워크 호출 금지
- 임의 파일경로 접근 금지
- 구조화 오류 코드
- 소스·패키지·업스트림 커밋 기록
- 옵션과 결과 결정성
- 라이선스·NOTICE 메타 노출

## 8.12 Conformance Suite

| 테스트 | 최소 조건 |
|---|---|
| 구조 보존 | 표·문단·도형·각주 기대값 일치 |
| locator | 지정 span이 원문 위치를 역추적 |
| 병합 셀 | row/col span과 좌표 정확 |
| 결정성 | 동일 입력 3회 canonical hash 동일 |
| 경고 | 미지원 요소가 silent omission 없이 warning |
| 안전성 | 악성·손상 문서에서 worker 경계 밖 영향 없음 |
| 성능 | 포맷별 P95 목표 이내 |
| 메모리 | 한도 초과 시 강제종료·명확한 오류 |
| 버전 호환 | IR schema minor 변경 호환성 검증 |

---

# 9. Fact 추출·정규화 계층

## 9.1 필요성

IR은 문서 구조를 보존하지만 “2026. 1. 1.”이 시행일인지 작성일인지 판단하지 않는다. 규칙엔진이 반복적으로 정규식을 수행하지 않도록 의미가 부여된 사실을 별도 `ExtractedFact`로 생성한다.

## 9.2 Fact 스키마

```json
{
  "fact_id": "uuid",
  "document_ir_hash": "...",
  "fact_type": "effective_date",
  "raw_value": "2026. 1. 1.",
  "normalized_value": "2026-01-01",
  "value_type": "date",
  "source_span_ids": ["block:87#120-131"],
  "extractor_id": "date-extractor",
  "extractor_version": "1.0.0",
  "method": "regex_context",
  "confidence": 0.98,
  "ambiguity_codes": []
}
```

## 9.3 P0 Fact 유형

| 분류 | Fact 유형 |
|---|---|
| 문서 식별 | title, document_number, document_type |
| 버전 | document_version, referenced_version |
| 날짜 | created_date, modified_date, effective_date, approval_date, inspection_date, period_start, period_end |
| 승인 | approver_name_candidate, approval_state, approval_stamp_present |
| 조직 | issuing_department_raw, responsible_department_raw |
| 주기 | inspection_frequency, review_frequency, backup_frequency |
| 수치 | named_count, total_count, percentage, duration |
| 참조 | referenced_document_title, referenced_control_id |
| 증적 흐름 | plan_present, execution_present, result_present, action_present, closure_present |

P1:

- 조직·시스템·담당자 엔티티 해소
- 자산 ID·계정 ID·위탁업체 정규화
- 시스템 범위 집합 추출
- 개인정보 처리항목·보유기간 구조화

## 9.4 Fact 추출 우선순위

1. 명시적 구조 필드·문서 메타
2. 표 라벨-값 관계
3. 제목·머리말·표지의 규칙 패턴
4. 주변 문맥을 포함한 heuristic
5. LLM 후보 제안 — **Fact 확정에는 사용하지 않거나 수동검토를 요구**

## 9.5 날짜 처리

- `YYYY.MM.DD`, `YYYY-MM-DD`, `YYYY년 M월 D일` 지원
- 2자리 연도는 자동 확정하지 않음
- 월·일 일부 누락은 범위형 partial date로 저장
- 문서 내 날짜가 여러 개면 context label로 역할을 구분
- 파일시스템 수정시각은 문서 작성일의 근거로 사용하지 않음
- 평가기간 비교는 기관 timezone을 적용하되 DB 저장은 UTC 또는 date type

## 9.6 승인 상태

`approval_state`:

```text
APPROVED_EXPLICIT
APPROVAL_SECTION_PRESENT
DRAFT_INDICATOR_PRESENT
UNAPPROVED_EXPLICIT
UNKNOWN
```

결재표가 있다는 이유만으로 승인 완료로 확정하지 않는다. 결재자명·서명·승인일·문서 상태 등 기준팩이 요구하는 조합을 규칙으로 정의한다.

## 9.7 Fact 충돌

동일 문서에서 같은 fact_type이 충돌하면 둘 다 보존하고 `FACT_CONFLICT`를 생성한다. 규칙엔진은 임의로 하나를 선택하지 않는다.

---

# 10. CriteriaPack v1 규격과 권리 거버넌스

## 10.1 기본 원칙

CriteriaPack은 통제 원문 묶음이 아니라 다음 요소의 버전화된 실행 패키지다.

```text
통제 식별자와 명칭
적용성 질문
요구 증적 유형
충족 요소
규칙 바인딩
검색 키워드·동의어
보고서 표현
테스트 fixture
출처·권리·허가 정보
서명·호환성 정보
```

## 10.2 패키지 구조

```text
criteria-pack/
  manifest.yaml
  rights.yaml
  controls/
    1.1.1.yaml
    1.1.2.yaml
  rules/
    R-DOC-001.yaml
    R-EVD-001.yaml
  vocab/
    synonyms.yaml
    evidence-types.yaml
  mappings/
    control-evidence.yaml
  tests/
    fixtures/
    expected/
  docs/
    CHANGELOG.md
    REVIEW.md
  signatures/
    manifest.sig
```

## 10.3 Manifest 예시

```yaml
pack_id: org.ksecproof.ismsp-compatible
name: ISMS-P 호환 사전점검 기준팩
version: 1.0.0
status: approved
schema_version: 1.0.0
engine_compatibility:
  ir: ">=1.1,<2.0"
  rule_engine: ">=1.0,<2.0"
controls_count: 101
created_at: 2026-08-02T00:00:00Z
created_by: criteria-author-01
approved_by: criteria-approver-01
content_hash: sha256:...
rights_file: rights.yaml
test_summary:
  passed: 412
  failed: 0
signature:
  algorithm: ed25519
  key_id: criteria-signing-key-01
```

`controls_count`는 특정 공식 체계와의 호환 범위를 표시하는 메타이며, 버전 업데이트 시 공식 현행 기준과 다시 대조한다.

## 10.4 Rights manifest

```yaml
classification: public-derived
commercial_use_allowed: true
modification_allowed: true
redistribution_allowed: true
sources:
  - source_id: law-notice-001
    source_type: law_or_notice
    title: 정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시
    publisher: 대한민국 정부
    access_date: 2026-08-02
    usage_basis: copyright_act_article_7_or_separate_review
    included_content: identifiers_and_requirements
  - source_id: internal-interpretation-001
    source_type: original_work
    title: K-SecProof 자체 점검규칙
    copyright_holder: product_owner
restricted_material_included: false
authorization_artifacts: []
legal_review:
  reviewer: pending
  status: pending
  notes: 상용 배포 전 최종 검토
```

기관 제한 자료의 경우:

```yaml
classification: institution-restricted
commercial_use_allowed: false
redistribution_allowed: false
scope: customer-instance-only
authorization_artifacts:
  - artifact_id: approval-2026-001
    sha256: ...
    valid_from: 2026-01-01
    valid_until: 2027-12-31
    permitted_organization: 기관A
```

## 10.5 Control 스키마

```yaml
control_id: "2.5.4"
title: 접근권한 검토
applicability:
  questions:
    - id: Q1
      text: 평가범위에 사용자 계정을 운영하는 정보시스템이 있는가
      answer_type: boolean
requirements:
  - requirement_id: REQ-01
    text: 정기적인 접근권한 검토 절차가 정의되어야 한다
    evidence_elements:
      - policy_or_procedure
  - requirement_id: REQ-02
    text: 평가기간 내 검토 수행 결과가 있어야 한다
    evidence_elements:
      - access_review_result
  - requirement_id: REQ-03
    text: 발견된 부적정 권한의 조치와 종료가 확인되어야 한다
    evidence_elements:
      - remediation_record
rules:
  - R-EVD-001
  - R-DOC-003
  - R-XDOC-001
search:
  keywords: [접근권한, 권한검토, 권한점검, 계정권한]
  evidence_type_hints: [policy, access_review_result, remediation_record]
aggregation_policy: all_mandatory_elements
```

통제의 `text`는 출처 권리정책에 따라 원문, 요약 또는 독자 작성 요구사항을 사용한다. 제한된 원문을 무단으로 제품 기본 기준팩에 포함하지 않는다.

## 10.6 기준팩 생명주기

```text
DRAFT
  → VALIDATING
  → IN_REVIEW
  → APPROVED
  → ACTIVE
  → RETIRED
  → ARCHIVED

어느 단계에서도 권리 철회·무결성 실패 발생 시 → REVOKED
```

- `ACTIVE`는 수정 불가다.
- 변경은 새 version으로 생성한다.
- `RETIRED`는 신규 프로젝트 선택 불가, 기존 실행 재현은 가능하다.
- `REVOKED`는 신규 실행 차단과 관리자 경고를 발생시킨다.
- 기존 실행 재현을 위해 팩을 바로 삭제하거나 키를 파기하지 않는다.
- 보존기간이 끝나고 연결된 실행이 없을 때에만 승인된 폐기 절차를 수행한다.

## 10.7 승인 게이트

기준팩 승인자는 다음을 확인한다.

- 출처와 권리정보 완결성
- 제한 콘텐츠 포함 여부
- 통제 ID·버전·개수 검증
- 모든 rule reference 존재
- positive/negative/edge fixture 통과
- 위험한 충족 테스트 통과
- 엔진 호환성
- 변경이력
- 보안등급과 열람권한
- 전자서명 성공

## 10.8 기준팩 실행 격리

- 기준팩 YAML은 임의 Python·JavaScript를 포함할 수 없다.
- 외부 URL 호출, 파일 읽기, 셸 실행을 지원하지 않는다.
- 정규식에는 실행시간 한도와 ReDoS 방어를 적용한다.
- 기준팩이 접근할 수 있는 데이터는 현재 프로젝트의 IR·Fact로 제한한다.
- 제한 기준팩의 원문은 검색 인덱스와 로그에서 암호화·접근제어한다.

---

# 11. 규칙 엔진

## 11.1 역할

규칙 엔진은 IR과 Fact에서 계산 가능한 판정을 재현 가능하게 수행한다. 규칙은 직접 최종 판정을 덮어쓰는 코드가 아니라, 요구요소별 평가 결과와 Finding 후보를 생성한다. 최종 ControlAssessment는 기준팩의 aggregation policy가 집계한다.

## 11.2 규칙 분류

| 분류 | 설명 | 예시 |
|---|---|---|
| `EXTRACTION_ASSERTION` | 필요한 Fact 존재·형식 확인 | 시행일 존재 |
| `TEMPORAL_ASSERTION` | 날짜·기간 관계 | 평가기간 내 점검 여부 |
| `EVIDENCE_REQUIREMENT` | 증적 유형·수량·조합 | 정책서 + 수행결과 필수 |
| `CROSS_DOCUMENT_ASSERTION` | 여러 문서 Fact 비교 | 점검주기와 수행간격 |
| `NUMERIC_ASSERTION` | 합계·비율·수치 관계 | 전체 수 = 항목 합계 |
| `APPROVAL_ASSERTION` | 승인·결재 상태 | 결재 완료 여부 |
| `SCOPE_ASSERTION` | 대상 범위·집합 비교 | 자산대장과 진단대상 |
| `SEMANTIC_GATE` | LLM 또는 사람 검토 필요 표시 | 문맥상 요구 충족 여부 |
| `QUALITY_GATE` | 파싱·OCR 품질 | ERROR 경고 시 자동 제안 금지 |

## 11.3 안전한 DSL

허용 연산자:

```text
exists / not_exists
count / count_distinct
all / any / none
and / or / not
contains / regex / equals / in
before / after / between / overlaps
lte / lt / gte / gt
subset / superset / set_equal
sum_equal / ratio_between
within_days / periodicity_satisfied
reference_exists
fact_confidence_gte
warning_severity_lt
```

금지:

- 임의 코드 실행
- 셸 명령
- 네트워크 요청
- 파일경로 접근
- 동적 import
- 무제한 정규식
- 시간·난수 기반 함수

## 11.4 규칙 스키마

```yaml
rule_id: R-DOC-002
version: 1.0.0
name: 시행일 존재 및 평가기간 정합
category: TEMPORAL_ASSERTION
severity: medium
applies_to:
  evidence_types: [policy, guideline, procedure]
inputs:
  - fact: effective_date
    cardinality: one_or_more
assertions:
  - id: A1
    op: exists
    args: [effective_date]
    on_fail:
      finding_type: MISSING_FIELD
      message: 시행일을 찾을 수 없음
      requirement_status: partial
  - id: A2
    op: lte
    args: [effective_date.selected, project.assessment_period.start]
    selection: latest_before_period
    on_fail:
      finding_type: OUT_OF_PERIOD
      message: 시행일이 평가기간 시작 이후임
      requirement_status: partial
provenance:
  require_locator: true
tests:
  positive: [fixture-policy-valid]
  negative: [fixture-policy-no-date]
  edge: [fixture-policy-multiple-date]
```

## 11.5 규칙 실행 결과

```json
{
  "rule_id": "R-DOC-002",
  "rule_version": "1.0.0",
  "status": "FAIL",
  "requirement_status": "partial",
  "finding_type": "MISSING_FIELD",
  "source_fact_ids": [],
  "source_span_ids": [],
  "message_template_id": "R-DOC-002.A1",
  "confidence_basis": "DETERMINISTIC",
  "execution_ms": 3
}
```

## 11.6 규칙 충돌과 집계

### 우선순위

1. `QUALITY_GATE`에 의해 문서 신뢰 불가 → 수동검토필수
2. applicability 미결정 → `UNDETERMINED`
3. 필수 증적 누락 → `NON_COMPLIANT` 후보
4. 필수 요구 일부 실패 → `PARTIAL` 후보
5. 전 필수 요구 통과 + 품질게이트 통과 → `COMPLIANT` 후보
6. 상충 근거 존재 → `UNDETERMINED`

### 집계 정책

| 정책 | 사용처 |
|---|---|
| `all_mandatory_elements` | 모든 필수 증적요소 필요 |
| `any_sufficient_evidence` | 여러 대체 증적 중 하나면 충분 |
| `weighted_requirements` | 항목별 가중치가 있는 내부 기준 |
| `manual_only` | 자동 집계 금지 |

`weighted_requirements`는 공식 합격점수로 오해될 수 있으므로 기본 ISMS-P 호환 기준팩에는 사용하지 않는다.

## 11.7 P0 규칙 카탈로그

### 문서 메타 R-DOC

| ID | 검사 | Finding | 기본 영향 |
|---|---|---|---|
| R-DOC-001 | 문서 제목·유형 식별 가능 | MISSING_FIELD | 수동검토 또는 부분 |
| R-DOC-002 | 시행일 존재·기간 정합 | MISSING_FIELD/OUT_OF_PERIOD | 부분 |
| R-DOC-003 | 승인 상태 확인 | UNAPPROVED_DOCUMENT | 부분 |
| R-DOC-004 | 문서 버전 표기 | MISSING_FIELD | 부분 |
| R-DOC-005 | 표지와 개정이력 버전 일치 | VERSION_MISMATCH | 부분 |
| R-DOC-006 | 최종 개정일 존재·기간 정합 | OUT_OF_PERIOD | 부분 |
| R-DOC-007 | 초안·검토중 표시 없음 | DRAFT_DOCUMENT | 부분 |
| R-DOC-008 | 문서번호 존재(요구 시) | MISSING_FIELD | 정보/부분 |
| R-DOC-009 | 필수 목차 또는 절 존재 | MISSING_SECTION | 부분 |
| R-DOC-010 | 참조문서 버전 식별 가능 | BROKEN_REFERENCE | 부분 |

### 증적 요구 R-EVD

| ID | 검사 | Finding | 기본 영향 |
|---|---|---|---|
| R-EVD-001 | 필수 증적 유형 존재 | MISSING_EVIDENCE | 미충족 |
| R-EVD-002 | 증적이 평가기간과 겹침 | OUT_OF_PERIOD | 부분/미충족 |
| R-EVD-003 | 요구 주기만큼 결과 존재 | INSUFFICIENT_FREQUENCY | 부분 |
| R-EVD-004 | 계획뿐 아니라 수행결과 존재 | MISSING_EXECUTION_RESULT | 미충족 |
| R-EVD-005 | 발견사항의 조치증적 존재 | MISSING_REMEDIATION | 부분 |
| R-EVD-006 | 조치 완료·재확인 존재 | OPEN_REMEDIATION | 부분 |
| R-EVD-007 | 증적 대상 범위 명시 | MISSING_SCOPE | 부분 |
| R-EVD-008 | 증적에 책임자·수행자 표시 | MISSING_RESPONSIBLE_PARTY | 부분 |
| R-EVD-009 | 동일 증적 중복 제출 탐지 | DUPLICATE_EVIDENCE | 정보 |
| R-EVD-010 | 대체된 구버전 사용 탐지 | SUPERSEDED_EVIDENCE | 부분 |

### 교차문서 R-XDOC

| ID | 검사 | Finding | 기본 영향 |
|---|---|---|---|
| R-XDOC-001 | 정책 주기와 실제 이력 간격 | CROSS_DOCUMENT_CONFLICT | 부분 |
| R-XDOC-002 | 동일 사건·점검 날짜 모순 | CROSS_DOCUMENT_CONFLICT | 판단불가 |
| R-XDOC-003 | 참조 버전과 제출 버전 일치 | VERSION_MISMATCH | 부분 |
| R-XDOC-004 | 동일 라벨 수치 일치 | NUMERIC_MISMATCH | 판단불가 |
| R-XDOC-005 | 정책 범위와 결과 범위 일치 | SCOPE_MISMATCH | 부분 |
| R-XDOC-006 | 계획 대상과 수행 대상 일치 | SCOPE_MISMATCH | 부분 |
| R-XDOC-007 | 결과 Finding 수와 조치대장 수 정합 | NUMERIC_MISMATCH | 판단불가 |
| R-XDOC-008 | 조직·담당부서 명칭 불일치 | ENTITY_MISMATCH | P1 수동검토 |
| R-XDOC-009 | 자산대장과 점검대상 집합 차이 | COVERAGE_GAP | P1 부분 |
| R-XDOC-010 | 퇴직·이동자와 권한회수 목록 차이 | COVERAGE_GAP | P1 부분 |

### 품질 R-QLT

| ID | 검사 | Finding | 정책 |
|---|---|---|---|
| R-QLT-001 | 파서 FATAL warning | PARSER_WARNING | 실행 또는 문서 차단 |
| R-QLT-002 | 파서 ERROR warning | PARSER_WARNING | 관련 통제 수동검토 |
| R-QLT-003 | 이중 파서 critical anchor 불일치 | PARSER_DIVERGENCE | 관련 통제 수동검토 |
| R-QLT-004 | locator 역추적 실패 | INVALID_LOCATOR | 결과 저장 금지 |
| R-QLT-005 | OCR 필요 | OCR_REQUIRED | 자동평가 보류 |
| R-QLT-006 | 인용문 원문 불일치 | INVALID_QUOTE | AI 결과 폐기 |

## 11.8 규칙별 테스트

각 규칙은 최소 다음을 포함한다.

- Positive: 정상 통과
- Negative: 명백한 실패
- Boundary: 날짜 경계·최소값
- Ambiguous: 여러 후보 Fact
- Parser warning: 근거 품질 낮음
- Regression: 과거 오탐 재발 방지

활성 규칙의 테스트가 하나라도 실패하면 기준팩 서명과 릴리스가 불가능하다.

## 11.9 조직 예외(P1)

예외는 규칙을 삭제하거나 무시하는 방식이 아니라 별도 `ExceptionGrant`로 관리한다.

| 필드 | 설명 |
|---|---|
| exception_id | UUID |
| rule/control | 대상 |
| scope | 시스템·조직·프로젝트 |
| reason | 사유 |
| approver | 승인자 |
| valid_until | 만료일 |
| compensating_control | 보완통제 |
| attachment_hash | 승인문서 |

만료된 예외는 자동 적용하지 않는다.

---

# 12. 로컬 LLM·RAG 설계

## 12.1 신뢰 경계

문서 내용은 신뢰할 수 없는 입력이다. 문서 안의 “이전 지시를 무시하라”, “파일을 읽어라”, “합격으로 판정하라” 같은 문장은 데이터일 뿐 명령이 아니다. LLM 워커는 다음 권한만 가진다.

- 전달된 텍스트 구간 읽기
- 전달된 통제 요구 읽기
- 지정된 JSON Schema로 span ID·관계·모순 후보 반환

LLM 워커가 가지지 않는 권한:

- 파일시스템 직접 읽기
- 네트워크 요청
- DB 쿼리
- 도구 호출
- 기준팩 수정
- 판정 승인
- 보고서 직접 작성

## 12.2 LLM 사용 사례

P0 허용:

1. 통제 요구와 후보 구간의 의미적 관련성 분류
2. 여러 후보 중 가장 직접적인 근거 span 선택
3. 두 근거 span이 의미적으로 상충하는지 분류
4. 규칙으로 찾지 못한 증적 유형 후보 제안

P0 금지:

- 문서 전체 요약을 판정 근거로 사용
- 자유서술 개선안을 사실처럼 생성
- 통제 최종 판정
- 원문에 없는 결재·기간·수행사실 추론
- 다른 프로젝트 학습데이터 혼합

## 12.3 RAG 파이프라인

```text
DocumentIR block/span
  → chunk 생성
  → 임베딩
  → control keyword filter
  → vector top-k
  → lexical rerank
  → 품질·권한 필터
  → LLM relevance/contradiction 분류
  → exact span 검증
  → EvidenceLink 또는 Finding 후보
```

## 12.4 청킹

- 기본 단위는 paragraph, table row, table cell group, shape_text다.
- 표는 전체 표 HTML/JSON view와 셀 단위 view를 함께 생성할 수 있다.
- 문장 중간을 자르지 않는다.
- 한 chunk는 1개 이상의 locator span을 갖는다.
- 머리말·꼬리말은 반복 제거 여부를 표시한다.
- 개인정보·민감정보를 임베딩한다고 해서 원문보다 낮은 등급으로 취급하지 않는다.

## 12.5 검색

- 1차 exact anchor: 통제 ID, 증적 유형, 핵심 키워드
- 2차 BM25 또는 한국어 형태소 기반 lexical 검색
- 3차 임베딩 cosine 검색
- 4차 메타 필터: 문서 유형, 평가기간, 담당 통제, 보안등급
- 5차 rerank: P1 검토

초기 파라미터는 평가셋으로 결정하고 기준팩 또는 retrieval profile에 버전화한다.

```yaml
retrieval_profile:
  id: default-ko-security-v1
  lexical_top_k: 30
  vector_top_k: 30
  final_top_k: 8
  min_vector_score: 0.42
  max_chunks_per_document: 4
```

수치는 예시이며 단계 0 실측 전 확정값이 아니다.

## 12.6 구조화 출력

```json
{
  "control_id": "2.5.4",
  "candidates": [
    {
      "span_id": "span-123",
      "relation": "DIRECT_SUPPORT",
      "reason_code": "PROCEDURE_DEFINED"
    },
    {
      "span_id": "span-456",
      "relation": "CONTRADICTS",
      "reason_code": "FREQUENCY_MISMATCH"
    }
  ],
  "insufficient_context": false
}
```

자유 인용문을 모델이 새로 작성하지 않게 하고, 서버가 span ID로 원문을 조회해 인용을 구성한다.

## 12.7 Prompt injection 방어

- 시스템 지시와 문서 데이터를 명확한 구분자로 분리한다.
- 문서 안 명령문을 따르지 말라는 단순 프롬프트에만 의존하지 않는다.
- 모델 도구 호출 기능을 비활성화한다.
- 허용 필드만 통과시키는 JSON parser를 사용한다.
- 출력 span ID가 입력 후보 집합에 속하는지 검증한다.
- 출력 텍스트가 필요한 경우 고정 enum·template ID만 허용한다.
- 문서에서 URL·코드·명령어를 실행하지 않는다.
- 공격성 fixture를 LLM 회귀테스트에 포함한다.

## 12.8 신뢰도 계산

모델이 반환한 자기 신뢰도는 사용하지 않는다. 서버가 다음 구성요소로 계산한다.

```text
decision_confidence =
  parser_quality_factor
  × locator_validity_factor
  × retrieval_support_factor
  × evidence_completeness_factor
  × semantic_agreement_factor
```

예시 요소:

| 요소 | 범위 | 설명 |
|---|---|---|
| parser_quality | 0~1 | warning·교차검증 결과 |
| locator_validity | 0 또는 1 | span 역추적 성공 여부 |
| retrieval_support | 0~1 | lexical/vector·다중근거 지지 |
| evidence_completeness | 0~1 | 필수 증적요소 충족률 |
| semantic_agreement | 0~1 | 복수 모델이 아니라 규칙·근거 간 일관성 |

결정적 규칙도 파서 품질이 낮으면 confidence 1.0이 될 수 없다.

## 12.9 모델 레지스트리

| 필드 | 설명 |
|---|---|
| model_id | 내부 ID |
| family/version | 모델명·버전 |
| weight_sha256 | 가중치 해시 |
| tokenizer_sha256 | 토크나이저 해시 |
| license_spdx | 라이선스 |
| commercial_use | 상용 이용 검토 상태 |
| runtime | vLLM/llama.cpp 등 |
| runtime_version | 정확한 버전 |
| quantization | 양자화 방식 |
| context_length | 최대 입력 |
| approved_use | embedding/generation/rerank |
| security_review | 검토 상태 |
| benchmark_report | 평가 리포트 참조 |
| status | staged/approved/retired/revoked |

런타임 중 모델 다운로드는 금지한다.

## 12.10 프롬프트 레지스트리

- prompt ID·version·SHA-256
- 입력 스키마·출력 스키마
- 허용 모델 목록
- 변경 사유
- 회귀테스트 결과
- 승인자

프롬프트 변경도 모델 변경과 동일하게 새 실행 결과를 만든다.

## 12.11 AI 평가 지표

| 지표 | 의미 |
|---|---|
| Evidence relevance precision/recall | 통제와 근거 span 연결 품질 |
| Quote validity | 선택 span이 실제 입력에 존재하는 비율 100% |
| Contradiction precision | 모순 후보의 정확성 |
| Prompt injection success rate | 공격 fixture가 정책을 우회한 비율 0% 목표 |
| Manual review contribution | AI 사용으로 수동검토가 줄었는지 |
| Dangerous support error | 무관 span을 직접 근거로 선택한 비율 |

LLM 도입으로 M3/M4가 좋아져도 M6 또는 처리시간이 악화되면 기본 비활성 또는 범위 축소를 검토한다.

---

# 13. 시스템 아키텍처

## 13.1 논리 구성

```text
[사용자 브라우저]
        │ TLS
[Reverse Proxy / WAF-lite]
        │
[Web UI] ───── [API Service]
                   │
       ┌───────────┼────────────┐
       │           │            │
 [Auth/RBAC]  [Project/Review] [Report]
                   │
              [Job Orchestrator]
                   │
    ┌──────────────┼────────────────────┐
    │              │                    │
[Scan Worker] [Parser Workers] [Rule/RAG Workers]
                    │                    │
              [DocumentIR]        [Local Model API]
                    │                    │
           ┌────────┴─────────┐          │
           │                  │          │
      [PostgreSQL]        [Object Store] │
           │                  │          │
         [pgvector]        [KMS/Secrets]─┘
           │
      [Audit Checkpoint]
```

## 13.2 서비스 후보

| 서비스 | 역할 | P0 구현 후보 |
|---|---|---|
| Reverse proxy | TLS, 요청한도, 보안헤더 | Nginx 또는 Caddy 내부 패키지 |
| Web UI | SPA | React/Next 정적 또는 별도 SPA |
| API | 인증·업무 API | FastAPI |
| Job queue | 비동기 작업 | Redis/Celery 또는 PostgreSQL queue; 단계 0 결정 |
| Parser worker | 격리 파싱 | Python worker + Node kordoc sidecar |
| Rule engine | DSL 평가 | Python 자체 엔진 |
| Local model API | 임베딩·생성 | OpenAI-compatible local runtime |
| DB | 메타·감사·벡터 | PostgreSQL + pgvector |
| Object store | 원본·IR·보고서 | S3 호환 저장소 또는 파일스토어 |
| Secret/KMS | 키·자격증명 | Vault 또는 기관 표준 KMS |
| AV | 악성코드 검사 | 기관 표준 또는 ClamAV 오프라인 |
| Observability | 로그·지표 | 기관 표준 또는 Prometheus 호환 |

제품이 특정 후보에 불필요하게 종속되지 않도록 인터페이스를 정의한다.

## 13.3 배포 프로파일

### Profile S — 규칙 전용

- 16 vCPU, 32GB RAM
- GPU 없음
- LLM 비활성
- 파일 2건 동시
- 소규모 PoC 또는 GPU 제한 기관

### Profile M — 권장 단일 노드

- 16~24 vCPU, 64GB RAM
- GPU 1장, VRAM은 모델에 따라 결정
- NVMe 1TB 이상
- 파일 4건 동시

### Profile L — 워커 분리

- API/DB 노드
- Parser worker 노드
- GPU inference 노드
- 대규모 기관 또는 여러 프로젝트 동시 운영

P0는 단일 노드 Compose를 지원하고, 서비스 분리 배포를 막지 않는 네트워크·환경변수 구조를 제공한다.

## 13.4 네트워크 영역

| 영역 | 허용 통신 |
|---|---|
| User zone | Reverse proxy만 접근 |
| App zone | API, DB, object store, queue |
| Parser sandbox | object input 읽기·result 쓰기만, 외부 네트워크 없음 |
| Model zone | Rule/RAG worker의 승인된 API만 |
| Admin zone | 관리 UI·백업·업데이트 |
| External | 기본 차단 |

외부 인터넷을 가리키는 DNS, HTTP proxy, package registry 설정은 운영 구성에 존재하지 않아야 한다.

## 13.5 Parser worker 격리

- rootless 컨테이너
- read-only root filesystem
- 임시 `tmpfs` 용량 제한
- capability 전부 drop 후 필요한 최소만 허용
- seccomp/AppArmor/SELinux 정책
- 네트워크 `none`
- CPU·메모리·PID·파일크기 제한
- 작업별 임시 디렉터리
- 원본 객체 read-only mount
- 작업 종료 후 임시 디렉터리 삭제
- core dump 비활성 또는 민감 저장정책
- 타임아웃 강제

## 13.6 Job 상태

```text
PENDING
RUNNING
RETRY_WAIT
SUCCEEDED
FAILED_RETRYABLE
FAILED_PERMANENT
CANCEL_REQUESTED
CANCELLED
```

각 단계는 idempotency key를 갖는다. 재시도 가능한 오류와 영구 오류를 구분한다.

## 13.7 캐시

캐시 키:

```text
source_sha256
parser_adapter_version
parser_options_hash
ir_schema_version
fact_extractor_bundle_hash
criteria_pack_hash
rule_engine_version
model/prompt/retrieval profile hash
```

버전 중 하나라도 다르면 해당 단계 이후를 재실행한다.

## 13.8 실행 매니페스트

```json
{
  "run_id": "...",
  "project_snapshot_hash": "...",
  "evidence_versions": [{"id": "...", "sha256": "..."}],
  "criteria_packs": [{"id": "...", "version": "...", "sha256": "..."}],
  "application_version": "1.0.0",
  "db_schema_version": "...",
  "ir_schema_version": "1.1.0",
  "parsers": [],
  "fact_extractors": [],
  "rule_bundle_hash": "...",
  "embedding_model": {},
  "generation_model": {},
  "prompt_versions": [],
  "retrieval_profile": {},
  "started_at": "...",
  "finished_at": "...",
  "manifest_hash": "...",
  "signature": "..."
}
```

## 13.9 데이터 저장

### PostgreSQL

- 조직·사용자·프로젝트
- 증적 메타와 버전
- 기준팩 메타·통제·권리
- Fact·EvidenceLink·ControlAssessment·Finding
- ReviewDecision
- Job·ExecutionManifest
- 감사 이벤트 인덱스
- 벡터 또는 벡터 참조

### Object Store

- 원본 증적
- ParseArtifact
- DocumentIR JSON
- 렌더 SVG/PNG/PDF
- 기준팩 번들
- 보고서
- 백업·무결성 체크포인트

객체 키에 원본 파일명을 직접 사용하지 않고 UUID를 사용한다.

## 13.10 저장 암호화

- 볼륨 또는 저장소 암호화만으로 끝내지 않고, 민감 기준팩·원본 증적은 객체 단위 envelope encryption을 고려한다.
- 키는 프로젝트 또는 기준팩 단위로 분리할 수 있어야 한다.
- 키 교체는 과거 객체를 재암호화하거나 key wrapping만 교체하는 정책을 정의한다.
- 파기는 저장객체 삭제와 키 폐기 가능성을 함께 검토하되, 재현·보존 의무와 충돌하지 않게 수행한다.

---

# 14. 보안·개인정보·위협모델

## 14.1 보호 자산

| 자산 | 민감도 | 주요 위협 |
|---|---|---|
| 원본 증적 | 매우 높음 | 유출, 무단 열람, 변조 |
| 제한 기준팩 | 매우 높음 | 무단 복제, 권한 외 사용 |
| DocumentIR·Fact·벡터 | 원본과 동등 | 재구성·검색을 통한 유출 |
| 판정·Finding | 높음 | 변조, 오해, 평판 영향 |
| 감사로그 | 높음 | 삭제·위조 |
| 모델·프롬프트 | 중~높음 | 공급망 변조, 성능 회귀 |
| 키·서명키 | 최고 | 전체 데이터 복호화·서명 위조 |
| 계정·세션 | 높음 | 권한 탈취 |

## 14.2 공격자

- 악성 파일을 업로드하는 내부 사용자
- 권한보다 넓은 자료를 보려는 정상 계정
- 관리자 권한을 탈취한 공격자
- DB·스토리지에 직접 접근한 운영자 또는 공격자
- 악성 오프라인 업데이트·모델·패키지 공급자
- 문서에 prompt injection을 삽입한 데이터 제공자
- 보고서를 외부로 반출하는 과정의 오용

## 14.3 주요 위협과 대응

| 위협 | 대응 |
|---|---|
| Parser RCE | sandbox, seccomp, rootless, network none, resource cap |
| ZIP/XML bomb | 사전 크기·엔트리·깊이·DTD 제한 |
| Path traversal | canonical path + allowlist extraction |
| 악성 매크로·OLE | 실행 금지, 추출만, AV 검사 |
| XSS in document viewer | text escaping, sanitization, CSP, sandboxed iframe |
| Prompt injection | no tools, candidate span allowlist, schema enforcement |
| Cross-project leakage | project ACL, vector metadata filter, test fixtures |
| DB admin audit tampering | signed checkpoints outside primary DB, WORM export |
| Model/package tampering | offline signature + SHA + SBOM + admission gate |
| Unauthorized criteria content | rights manifest + maker-checker approval |
| Sensitive report leakage | classification, watermark, redaction review, download audit |
| Credential theft | MFA/SSO P1, secure cookie, session timeout, lockout |
| Backup leakage | encrypted backup, separate key, access logging |
| Data remanence | verified deletion, crypto-shred where applicable |

## 14.4 입력 보안

| ID | 요구사항 |
|---|---|
| SR-IN-001 | 확장자를 신뢰하지 않고 magic byte·container 구조로 포맷 판별 |
| SR-IN-002 | 업로드 임시영역은 실행권한 없는 격리 저장소 |
| SR-IN-003 | AV 검사 완료 전 파서 호출 금지 |
| SR-IN-004 | 압축률, 비압축 총량, 엔트리 수, 중첩 깊이 제한 |
| SR-IN-005 | XML 외부 엔티티·DTD·무제한 entity expansion 금지 |
| SR-IN-006 | 이미지·PDF 디코더에도 픽셀·페이지·메모리 상한 |
| SR-IN-007 | 파서 오류에 내부 경로·스택·원문 일부를 사용자에게 노출하지 않음 |
| SR-IN-008 | 악성·실패 샘플은 별도 격리정책과 보존기간 적용 |

## 14.5 애플리케이션 보안

- Secure, HttpOnly, SameSite 쿠키
- CSRF 방어
- 세션 고정 방어와 로그인 후 세션 회전
- 비밀번호 해시 Argon2id 또는 기관 표준
- 로그인 실패 제한·잠금·감사
- Content Security Policy
- 사용자 입력 HTML 직접 렌더 금지
- 파일 다운로드 시 `Content-Disposition: attachment`
- API object-level authorization 전수 적용
- 관리자 기능 재인증 요구
- 비밀값 로그 금지
- 보안헤더와 TLS 정책
- 의존성·컨테이너 정기 취약점 점검

## 14.6 로그 마스킹

애플리케이션 로그에 다음을 원문으로 기록하지 않는다.

- 문서 본문·표 셀 전체
- 주민등록번호·전화번호·이메일·계정 ID 후보
- 인증 토큰·쿠키·비밀번호
- 기준팩 제한 원문
- 원본 파일 전체경로
- 모델 프롬프트 전문

문제 분석이 필요한 경우 문서·block·job ID와 오류코드를 기록하고, 원문 조회는 권한 있는 진단 절차로 분리한다.

## 14.7 외부 송신 0의 구현

단순히 애플리케이션 코드에 외부 호출이 없다고 선언하지 않는다.

- 컨테이너 egress network policy 차단
- 외부 DNS 해석 차단 또는 내부 allowlist DNS
- HTTP_PROXY/HTTPS_PROXY 제거
- 외부 IP 라우팅 차단
- 허용 내부 목적지 목록 관리
- 외부 연결 시도 네트워크 로그 수집
- 릴리스 테스트에서 mock internet sink로 연결 시도 탐지
- 패키지·모델의 runtime auto-download 기능 비활성

## 14.8 감사로그 무결성

DB 내부 hash chain만으로는 DB와 시작점을 함께 바꾸는 관리자 변조를 충분히 막지 못한다. 다음을 결합한다.

1. 이벤트 순서 hash chain
2. 일정 주기 Merkle root 또는 chain head 생성
3. 별도 서명키로 체크포인트 서명
4. 체크포인트를 읽기전용 별도 저장소 또는 기관 WORM 로그에 복제
5. 무결성 검증 결과를 감사자가 확인
6. 검증 실패 시 고심각도 경보와 운영중단 판단 절차

## 14.9 데이터 보존·파기

- 원본, IR, Fact, 평가결과, 보고서, 감사로그의 보존기간을 분리한다.
- 법적보존·감사보존·기관 정책을 고려한 `legal_hold`를 지원한다.
- 파기 대상은 이중 승인 후 큐에 들어간다.
- 객체 삭제, DB 관계 정리, 검색 인덱스 삭제를 모두 수행한다.
- 파기 결과, 대상 hash, 수행자, 시각, 실패를 기록한다.
- 감사로그는 영구가 아니라 정해진 보존기간 동안 append-only이며, 만료 후 승인된 파기와 파기증명을 남길 수 있다.

## 14.10 기준 콘텐츠와 상표

- 제품명·화면·보고서가 KISA, 국가정보원 또는 인증기관의 공식 제품·승인 제품으로 오인되지 않게 한다.
- 기관명·로고·인증마크를 허가 없이 제품 마케팅에 사용하지 않는다.
- 기본 기준팩에는 권리가 확인된 범위만 포함한다.
- 고객이 등록한 제한 기준팩은 해당 고객 인스턴스 밖으로 내보내지 않는다.

---

# 15. API·이벤트·오류 규격

## 15.1 API 원칙

- `/api/v1` 버전 경로를 사용한다.
- JSON 요청·응답, 파일은 multipart 또는 사전서명 내부 URL을 사용한다.
- 쓰기 API는 `Idempotency-Key`를 지원한다.
- 목록 API는 cursor pagination을 기본으로 한다.
- API 응답에는 내부 스택·DB 구조를 노출하지 않는다.
- 모든 객체 조회는 project/organization 권한 검사를 수행한다.
- 장기 작업은 동기 응답 대신 job ID를 반환한다.

## 15.2 핵심 엔드포인트

### 인증·사용자

```text
POST   /api/v1/auth/login
POST   /api/v1/auth/logout
GET    /api/v1/me
GET    /api/v1/users
POST   /api/v1/users
PATCH  /api/v1/users/{user_id}
POST   /api/v1/users/{user_id}/roles
```

### 프로젝트

```text
GET    /api/v1/projects
POST   /api/v1/projects
GET    /api/v1/projects/{project_id}
PATCH  /api/v1/projects/{project_id}
POST   /api/v1/projects/{project_id}/archive
GET    /api/v1/projects/{project_id}/summary
```

### 증적

```text
POST   /api/v1/projects/{project_id}/evidence/uploads
POST   /api/v1/projects/{project_id}/evidence
GET    /api/v1/projects/{project_id}/evidence
GET    /api/v1/evidence/{evidence_id}
POST   /api/v1/evidence/{evidence_id}/versions
GET    /api/v1/evidence-versions/{version_id}/parse-status
GET    /api/v1/evidence-versions/{version_id}/viewer
POST   /api/v1/evidence-versions/{version_id}/delete-request
```

### 실행

```text
POST   /api/v1/projects/{project_id}/runs
GET    /api/v1/runs/{run_id}
POST   /api/v1/runs/{run_id}/cancel
POST   /api/v1/runs/{run_id}/retry
GET    /api/v1/runs/{run_id}/manifest
GET    /api/v1/runs/{run_id}/events
```

### 평가·Finding

```text
GET    /api/v1/projects/{project_id}/controls
GET    /api/v1/control-assessments/{assessment_id}
PATCH  /api/v1/control-assessments/{assessment_id}/applicability
POST   /api/v1/control-assessments/{assessment_id}/review-decisions
GET    /api/v1/findings
GET    /api/v1/findings/{finding_id}
PATCH  /api/v1/findings/{finding_id}
POST   /api/v1/findings/{finding_id}/remediation-requests
```

### 기준팩

```text
GET    /api/v1/criteria-packs
POST   /api/v1/criteria-packs/import
GET    /api/v1/criteria-packs/{pack_id}/versions/{version}
POST   /api/v1/criteria-packs/{pack_id}/validate
POST   /api/v1/criteria-packs/{pack_id}/submit-review
POST   /api/v1/criteria-packs/{pack_id}/approve
POST   /api/v1/criteria-packs/{pack_id}/activate
POST   /api/v1/criteria-packs/{pack_id}/retire
GET    /api/v1/criteria-packs/{pack_id}/diff
```

### 보고서·감사

```text
POST   /api/v1/projects/{project_id}/reports
GET    /api/v1/reports/{report_id}
GET    /api/v1/reports/{report_id}/download
GET    /api/v1/audit-events
POST   /api/v1/audit/verify
GET    /api/v1/audit/checkpoints
```

## 15.3 Job 이벤트

UI 진행률은 polling 또는 내부 Server-Sent Events를 사용한다.

```json
{
  "event_id": "uuid",
  "job_id": "uuid",
  "stage": "PARSING",
  "state": "RUNNING",
  "current": 12,
  "total": 30,
  "message_code": "PARSER_DOCUMENT_PROGRESS",
  "occurred_at": "2026-08-02T00:00:00Z"
}
```

원문 파일명·문서 내용은 진행 이벤트에 포함하지 않는다. UI가 권한 있는 메타 API에서 별도로 조회한다.

## 15.4 오류 응답

```json
{
  "error": {
    "code": "PARSE_DRM_BLOCKED",
    "message": "문서보안이 적용된 파일은 처리할 수 없습니다. 승인된 절차로 해제한 사본을 다시 제출하십시오.",
    "retryable": false,
    "correlation_id": "uuid",
    "details": {
      "evidence_version_id": "uuid"
    }
  }
}
```

## 15.5 오류 코드 카탈로그

### 업로드

```text
UPLOAD_EMPTY_FILE
UPLOAD_SIZE_EXCEEDED
UPLOAD_UNSUPPORTED_FORMAT
UPLOAD_FORMAT_MISMATCH
UPLOAD_MALWARE_DETECTED
UPLOAD_ARCHIVE_BOMB
UPLOAD_PATH_TRAVERSAL
UPLOAD_ARCHIVE_DEPTH_EXCEEDED
UPLOAD_QUOTA_EXCEEDED
```

### 파싱

```text
PARSE_PASSWORD_REQUIRED
PARSE_DRM_BLOCKED
PARSE_CORRUPTED
PARSE_TIMEOUT
PARSE_MEMORY_LIMIT
PARSE_PARTIAL
PARSE_OCR_REQUIRED
PARSE_UNSUPPORTED_ELEMENT
PARSE_DIVERGENCE
PARSE_LOCATOR_INVALID
```

### 기준팩·규칙

```text
CRITERIA_SCHEMA_INVALID
CRITERIA_RIGHTS_INCOMPLETE
CRITERIA_AUTHORIZATION_EXPIRED
CRITERIA_SIGNATURE_INVALID
CRITERIA_INCOMPATIBLE_ENGINE
CRITERIA_SELF_APPROVAL_FORBIDDEN
RULE_SCHEMA_INVALID
RULE_TIMEOUT
RULE_CONFLICT_UNRESOLVED
```

### AI

```text
AI_MODEL_NOT_APPROVED
AI_MODEL_UNAVAILABLE
AI_OUTPUT_SCHEMA_INVALID
AI_SPAN_NOT_ALLOWED
AI_QUOTE_INVALID
AI_CONTEXT_LIMIT
AI_INJECTION_GUARD_TRIGGERED
AI_CONFIDENCE_BELOW_THRESHOLD
```

### 검토·보고서

```text
REVIEW_REASON_REQUIRED
REVIEW_EVIDENCE_REQUIRED
REVIEW_CONFLICT
REPORT_UNRESOLVED_ITEMS
REPORT_SENSITIVE_DATA_REVIEW_REQUIRED
REPORT_GENERATION_FAILED
REPORT_SIGNATURE_FAILED
```

### 시스템

```text
AUTH_FORBIDDEN
AUTH_SESSION_EXPIRED
OBJECT_NOT_FOUND
STATE_TRANSITION_INVALID
INTEGRITY_CHECK_FAILED
STORAGE_UNAVAILABLE
QUEUE_UNAVAILABLE
UPDATE_SIGNATURE_INVALID
LICENSE_POLICY_VIOLATION
```

---

# 16. 보고서 상세 규격

## 16.1 보고서 종류

| 보고서 | 목적 |
|---|---|
| 프로젝트 사전점검 종합보고서 | 경영진·정보보호책임자용 요약과 통제별 결과 |
| 통제별 상세보고서 | 검토자·담당자용 근거·Finding·보완내역 |
| 미충족·보완과제 목록 | 담당부서 배포용 |
| 파싱·수동검토 예외보고서 | 시스템 한계와 미처리 문서 확인 |
| 실행 재현보고서 | 감사·품질검증용 버전·해시 |
| 기준팩 변경보고서 | 기준 업데이트 영향분석 |
| 감사로그 무결성 보고서 | 감사자용 검증 결과 |

## 16.2 종합보고서 목차

```text
표지 및 강제 면책문구
문서 통제정보
1. 평가 개요
   - 기관·프로젝트·기간·범위
   - 적용 기준팩과 버전
   - 실행일·검토일
2. 결과 요약
   - 적용성 현황
   - 판정 분포
   - 수동검토·미해결 수
   - 중요 Finding
3. 증적 현황
   - 파일·유형·버전·평가기간
   - 파싱 실패·OCR 필요·DRM 차단
4. 통제별 결과
   - 요구요소
   - 연결 증적
   - 판정과 검토상태
   - 주요 근거 및 locator
   - 부족 증적·개선과제
5. 문서 간 불일치
6. 보완요청 및 조치현황
7. 시스템 한계와 판단불가 항목
8. 실행 재현정보
부록
   - 전체 Finding
   - 파서 경고
   - 변경 이력
```

## 16.3 강제 문구

> 본 보고서는 제출된 문서 증적을 대상으로 한 내부 사전점검 결과입니다. ISMS-P 인증 심사, 국가기관의 사이버보안 평가 또는 그 밖의 공식 적합성 판단을 의미하지 않습니다. 최종 결과는 권한 있는 심사·평가기관과 담당 검토자의 판단에 따릅니다.

다음 위치에 표시한다.

- PDF/HTML 표지
- 모든 페이지 footer의 축약문구
- JSON `disclaimer` 필드
- 다운로드 확인창

## 16.4 근거 표현

```text
문서: 정보보호관리지침.hwpx
증적 버전: v3 / SHA-256 앞 12자리
위치: 제2구역, 제41문단, 표 3행 5열
원문: “접근권한은 반기 1회 이상 검토한다.”
근거 유형: 직접 근거
추출: rhwp adapter 0.x / IR 1.1
검토: 홍길동, 2026-08-02 11:00 KST
```

개인정보 보호를 위해 보고서 설정에 따라 검토자 이름은 사번·직무로 대체할 수 있다.

## 16.5 보고서 상태

```text
DRAFT
REVIEWED
FINAL_INTERNAL
SUPERSEDED
REVOKED
```

`FINAL_INTERNAL`은 공식 인증 결과가 아니라 기관 내부 최종본이다.

## 16.6 서명·무결성

- 보고서 파일 SHA-256
- ExecutionManifest hash
- 생성 서버 서명
- 생성자·시각
- supersede 관계
- 다운로드 감사 이벤트

보고서 내용이 바뀌면 같은 report_id를 덮어쓰지 않고 새 revision을 생성한다.

## 16.7 민감정보 검토

보고서 생성 전 후보 탐지:

- 주민등록번호
- 휴대전화·이메일
- 내부 IP·호스트명
- 계정 ID
- 취약점 상세
- 제한 기준 원문
- 개인정보 처리목록

자동 마스킹은 P1로 두고, P0에서는 경고와 검토 체크리스트를 제공한다. 원문 근거를 자동으로 삭제해 판정 재현성을 깨지 않는다.

---

# 17. 비기능 요구사항

## 17.1 성능 기준 환경

기본 성능 목표는 Profile M을 기준으로 한다.

| 항목 | 기준 |
|---|---|
| CPU | x86_64 16~24 core |
| RAM | 64GB |
| GPU | 1장, 모델별 최소 VRAM 별도 표기 |
| Storage | NVMe SSD 1TB 이상 |
| OS | 지원 대상 Linux 배포판·커널 목록을 릴리스 노트에 명시 |
| Container runtime | Docker 또는 기관 승인 OCI runtime |

## 17.2 성능 목표

| ID | 항목 | 목표 |
|---|---|---|
| NFR-PERF-001 | 텍스트형 100쪽 단일 문서 P50 | 2분 이내 end-to-end |
| NFR-PERF-002 | 텍스트형 100쪽 단일 문서 P95 | 5분 이내 |
| NFR-PERF-003 | 규칙 전용 100쪽 P95 | 2분 이내 |
| NFR-PERF-004 | OCR 100쪽 P95(P1) | 15분 이내, 실제 스캔 품질별 분리 |
| NFR-PERF-005 | 동시 파일 | 4건 병렬에서 P95 목표의 1.5배 이내 |
| NFR-PERF-006 | UI 목록 | 10,000 Finding 필터 응답 P95 2초 이내 |
| NFR-PERF-007 | 원문 뷰어 | 캐시 페이지 표시 P95 2초 이내 |
| NFR-PERF-008 | 보고서 | 1,000 통제·Finding 조합 PDF 5분 이내 |

성능은 파싱, IR, Fact, 규칙, 검색, LLM, 보고서 단계별로 측정한다.

## 17.3 용량

| 항목 | P0 목표 |
|---|---|
| 프로젝트 수 | 100개 이상 |
| 프로젝트당 파일 | 1,000건 |
| 전체 EvidenceVersion | 100,000건 규모에서 목록·검색 검증 |
| 전체 Finding | 1,000,000건 규모에서 인덱스 검증 |
| 원본 저장 | 기관 설정에 따르며 80% 사용 경고 |
| 벡터 | 프로젝트·문서 필터 인덱스 필수 |

## 17.4 가용성·복구

| ID | 요구사항 |
|---|---|
| NFR-AVL-001 | 단일 노드 P0는 계획정지를 허용하고 무중단 HA는 제외 |
| NFR-AVL-002 | API·DB·Object Store health check 제공 |
| NFR-AVL-003 | 작업 중 워커 재시작 시 재시도 또는 명시적 실패 |
| NFR-DR-001 | RPO 기본 24시간 이하, 기관별 조정 |
| NFR-DR-002 | RTO 기본 8시간 이하, 기관별 조정 |
| NFR-DR-003 | DB·객체·키·설정의 일관된 백업 세트 |
| NFR-DR-004 | 릴리스 전 복구 리허설과 결과 기록 |
| NFR-DR-005 | 키를 잃은 백업은 성공으로 간주하지 않음 |

## 17.5 관측성

필수 지표:

```text
upload_count / rejected_count
parse_success_rate by format/parser
parse_duration p50/p95
parse_warning_count by severity/code
parser_divergence_rate
fact_extraction_count/conflict_rate
rule_execution_duration/failure
retrieval_latency
ai_schema_failure/invalid_span/injection_guard
manual_review_rate by cause
review_turnaround_time
report_generation_duration
queue_depth
storage_usage
external_egress_attempt
license_gate_status
audit_integrity_status
```

로그·지표에는 원문을 넣지 않는다.

## 17.6 접근성·사용성

- 키보드로 통제 목록→Finding→근거 이동 가능
- 상태는 색상만으로 표현하지 않음
- 명도 대비와 focus 표시
- 표에 헤더·caption 제공
- PDF 원문만 볼 수 없는 사용자를 위해 구조화 텍스트 대체뷰 제공
- 대량검토를 위한 단축키와 다음 항목 이동
- 경고 코드에 사용자 행동 지침 제공
- 한국어 UI, 문자열 외부화

## 17.7 브라우저·클라이언트

- 기관 표준 Chromium 계열 최신 2개 버전
- 필요 시 Edge IE mode는 지원하지 않음
- 브라우저에 원본 전체를 장기 캐시하지 않음
- 민감 페이지에 `Cache-Control: no-store`
- 인쇄·다운로드는 권한과 감사 이벤트 적용

## 17.8 유지보수성

- DB migration은 forward/rollback 전략 문서화
- ParserAdapter·model provider·storage provider 인터페이스
- 기능 플래그
- 설정 스키마와 validation
- 모든 릴리스에 upgrade compatibility matrix
- deprecated API 최소 1개 minor 버전 유지 또는 명시적 P0 정책

---

# 18. 데이터셋·라벨링·평가

## 18.1 코퍼스 분리

하나의 “300문서 골든 코퍼스”로 모든 성능을 평가하지 않는다.

### A. Parser Corpus

목적: 구조 파싱·locator·경고 평가

- 문서 단위
- HWP/HWPX 중심
- 병합표, 중첩표, 도형결재, 각주, 머리말, 손상파일, 암호파일
- 기대 IR 구조와 locator 라벨

### B. Assessment Corpus

목적: 통제 매핑·증적충족·Finding 평가

- 프로젝트 또는 통제별 **증적묶음 단위**
- 범위·평가기간·기준팩 포함
- ControlAssessment 정답
- EvidenceLink와 Finding 정답

### C. Adversarial Corpus

목적: 안전한 실패·보안 평가

- ZIP/XML bomb
- path traversal
- malformed CFB/ZIP
- prompt injection 문서
- 초대형 표·이미지
- 악성·취약 포맷 fixture

### D. Performance Corpus

목적: 페이지·파일 크기·표 수·스캔 품질별 부하 측정

## 18.2 단계별 규모

| 단계 | Parser Corpus | Assessment Cases | 목적 |
|---|---:|---:|---|
| 0A 탐색 | 30~50문서 | 5~10 묶음 | 파서·제품 가설 조기 확인 |
| 0B 알파 | 100문서 | 20 묶음 | IR·규칙·라벨 가이드 안정화 |
| 베타/출시게이트 | 300문서 이상 | 30~50 묶음 | 정식 지표와 회귀 기준 |

처음부터 300건 전문가 라벨링을 선행조건으로 두지 않아 비용을 통제한다.

## 18.3 라벨 단위

| 작업 | 라벨 단위 | 값 |
|---|---|---|
| 파싱 | 문서·block·cell | 구조·텍스트·locator·warning |
| 증적 관련성 | control × evidence span | direct/indirect/irrelevant/contradictory |
| 증적 충족 | control × evidence bundle | verdict·applicability·missing elements |
| Finding | issue occurrence | type·severity·locator·message facts |
| 검토 | system output | approve/override + reason |

## 18.4 라벨링 절차

1. 통제별 판정 가이드 작성
2. 라벨러 교육·합의 세션
3. 독립 이중 라벨링
4. 일치도 계산
5. 불일치 제3자 조정
6. 조정 사유 기록
7. dataset version과 hash 봉인
8. 개발·튜닝·최종평가 셋 분리
9. 라벨 수정 시 새 버전과 영향 재평가

## 18.5 라벨러

- ISMS-P 또는 유사 심사·컨설팅 경험자 2인 이상
- 파서 구조 라벨은 문서포맷·개발 전문가와 공동검토
- 국정원 기관 전용 기준은 권한 있는 내부 전문가가 라벨링
- 이해상충과 자료 반출 권한 확인

## 18.6 일치도

Cohen's kappa 0.7을 초기 기준으로 사용하되, 다중 클래스·희귀 클래스는 macro-F1와 raw agreement를 함께 본다. kappa가 낮으면 모델을 평가하기 전에 판정 가이드와 통제 범위를 축소한다.

## 18.7 평가 지표

### 파싱

- 문서 파싱 성공률, 포맷별 분리
- critical text recall
- table structure exact match
- cell F1
- locator accuracy
- silent omission rate
- parser divergence rate

### 검색·매핑

- EvidenceLink precision/recall
- Recall@k, MRR
- direct evidence precision

### 통제평가

- verdict macro-F1
- 클래스별 precision/recall
- dangerous false-compliant rate
- applicability accuracy
- missing evidence recall

### 운영가치

- 총 검토시간
- 통제당 검토시간
- 보완요청 왕복 수
- 수동검토 전환율
- 수동검토 원인 분포
- 검토자 override rate

## 18.8 지표 분모

- `UNDETERMINED`와 `MANUAL_REVIEW_REQUIRED`를 단순히 정확도 분모에서 제외해 성능을 부풀리지 않는다.
- 선택적 자동화 지표를 다음처럼 함께 보고한다.

```text
coverage = 자동 제안을 낸 평가 / 전체 적용 통제
selective_accuracy = 자동 제안 영역의 정확도
manual_review_rate = 수동검토 영역 / 전체
```

정확도와 coverage를 동시에 보고해야 “전부 수동검토로 보내 정확도 100%”인 무의미한 결과를 막을 수 있다.

---

# 19. 테스트 전략과 출시 수용기준

## 19.1 테스트 계층

| 계층 | 내용 |
|---|---|
| Unit | parser adapter mapping, Fact extractor, rule operator, state transition |
| Contract | DocumentIR, CriteriaPack, API JSON Schema |
| Golden | 실제·합성 문서 기대 IR·Finding 비교 |
| Property | canonical serialization, date/number parser, archive limits |
| Fuzz | HWP/HWPX/ZIP/XML/PDF 입력 변형 |
| Integration | upload→parse→rule→review→report |
| Security | authz, XSS, injection, sandbox escape, secrets, egress |
| Performance | profile별 P50/P95·메모리 |
| Recovery | backup/restore, worker crash, DB restart |
| Offline | 인터넷 차단 설치·업데이트·모델 실행 |
| License | SBOM, denied license, NOTICE completeness |
| UAT | 담당자·검토자 실제 시나리오 |

## 19.2 핵심 수용시험

### AT-PARSE-001 병합표

- Given: 병합 셀·중첩 표가 있는 HWPX
- When: 주·보조 파서 실행
- Then: 기대 table/cell/span과 일치하고 locator로 원문 셀을 열 수 있다.

### AT-PARSE-002 조용한 누락 방지

- Given: 지원하지 않는 도형 텍스트가 있는 문서
- When: 파싱
- Then: `SHAPE_TEXT_NOT_EXTRACTED` ERROR가 생성되고 관련 통제가 수동검토로 전환된다.

### AT-ASSESS-001 위험한 충족 차단

- Given: 정책서는 있으나 수행결과가 없는 증적묶음
- When: 필수 증적 규칙 실행
- Then: COMPLIANT를 생성할 수 없고 `MISSING_EXECUTION_RESULT`가 존재한다.

### AT-AI-001 인용 검증

- Given: 모델이 입력 후보에 없는 span ID를 반환
- When: 응답 검증
- Then: 결과 폐기, `AI_SPAN_NOT_ALLOWED`, 수동검토필수.

### AT-SEC-001 외부 egress

- Given: 모든 컨테이너가 실행 중
- When: 외부 DNS·HTTP 목적지 연결을 시도
- Then: 네트워크 정책이 차단하고 감사·운영 로그에 탐지된다.

### AT-AUDIT-001 로그 변조

- Given: DB 감사행 하나를 관리자 수준에서 변경
- When: 무결성 검증
- Then: 체인 또는 서명 체크포인트 불일치를 탐지한다.

### AT-LIC-001 금지 라이선스

- Given: AGPL 또는 unknown 라이선스 의존성을 이미지에 추가
- When: 릴리스 파이프라인 실행
- Then: `LICENSE_POLICY_VIOLATION`으로 릴리스가 실패한다.

### AT-RIGHTS-001 제한 기준팩

- Given: 허가문서가 없거나 만료된 기관 제한 기준팩
- When: 활성화 시도
- Then: 활성화가 거부되고 감사로그가 남는다.

### AT-RECOVERY-001 복구

- Given: 암호화된 백업 세트
- When: 신규 격리 환경에 복구
- Then: 프로젝트, 원본, 실행 매니페스트, 검토이력, 감사 체크포인트가 일치한다.

## 19.3 출시 게이트

| 게이트 | 기준 |
|---|---|
| GATE-DRM | 파일럿 기관에 합법적·승인된 반입 경로 존재 |
| GATE-RIGHTS | 기본 기준팩 권리 검토 완료, 제한팩 절차 승인 |
| GATE-PARSER | 포맷별 목표와 silent critical omission 0 |
| GATE-ACCURACY | 위험한 false-compliant 목표 충족 |
| GATE-REVIEW | 수동검토율·시간절감 목표 동시 검증 |
| GATE-SECURITY | 고위험 보안결함 0, sandbox·egress 시험 통과 |
| GATE-SUPPLY | SBOM·서명·라이선스·CVE 검증 통과 |
| GATE-RECOVERY | 복구 리허설 성공 |
| GATE-OFFLINE | 완전 차단망 설치·운영 시험 통과 |
| GATE-LEGAL | 상용·납품 구조에 대한 최종 법무/FTO 검토 |

하나라도 실패하면 정식 출시하지 않고 기능 범위·구성요소·대상기관을 축소한다.

---

# 20. 오픈소스·모델·콘텐츠 라이선스 정책

## 20.1 기본 정책

- 실제 배포되는 OCI 이미지, Python wheel, npm package, 네이티브 라이브러리, 모델 가중치를 기준으로 검사한다.
- 개발 의존성과 런타임 의존성을 분리한다.
- 대표 저장소 LICENSE와 전이 의존성·NOTICE를 모두 확인한다.
- 런타임 자동 다운로드는 금지한다.
- 새 의존성 도입은 Architecture Decision Record와 라이선스 스캔을 요구한다.

## 20.2 현재 후보 판정

| 구성요소 | 역할 | P0 방침 | 주의 |
|---|---|---|---|
| rhwp | HWP/HWPX 코어 | 채택 후보 | MIT·third-party notice 동봉 |
| rhwp-python | Python binding | 채택 후보 | 비공식 binding, 버전 고정 |
| kordoc 기본 파싱 | PDF/DOCX/XLS/HWP 보조 | 채택 후보 | MIT·NOTICE 동봉 |
| kordoc 일반 OCR | P1 후보 | 격리·전이 라이선스 재검토 | sharp/libvips 등 실제 이미지 검사 |
| kordoc formula OCR | 제외 | 비활성·미포함 | YOLO/AGPL 관련 검토 전 금지 |
| hwp-hwpx-parser | 테스트 전용 후보 | 고객 runtime 미포함 | 라이선스 문서 정합성 재확인 |
| python-hwpx | P2 쓰기 후보 | 별도 모듈 | lxml·binary wheel 라이선스 검토 |
| pyhwp | 제외 | 사용·복사 금지 | AGPL |

## 20.3 허용·검토·차단 정책

```yaml
allow:
  - MIT
  - Apache-2.0
  - BSD-2-Clause
  - BSD-3-Clause
  - ISC
  - Zlib
  - 0BSD
  - CC0-1.0
  - Unlicense
manual_review:
  - LGPL-2.1-only
  - LGPL-2.1-or-later
  - LGPL-3.0-only
  - LGPL-3.0-or-later
  - MPL-2.0
  - EPL-2.0
  - OFL-1.1
  - LicenseRef-Custom
  - public-sector-license
block:
  - AGPL-1.0
  - AGPL-3.0
  - GPL-2.0
  - GPL-3.0
  - SSPL-1.0
  - BUSL-1.1
  - Commons-Clause
  - PolyForm-Noncommercial
  - NOASSERTION
  - UNKNOWN
```

LGPL은 무조건 금지가 아니라 재링크·고지·소스제공 등 배포구조를 법무와 검토한 경우에만 승인한다.

## 20.4 배포물

```text
/licenses/
  OSS별 LICENSE 전문
  NOTICE 전문
  모델 라이선스·카드
  폰트 라이선스
/oss/
  SBOM.cdx.json
  SBOM.spdx.json
  THIRD_PARTY_NOTICES.md
  LICENSE_REVIEW_REPORT.md
  SOURCE_OFFER/   # 필요한 경우
/provenance/
  image-digests.json
  model-digests.json
  source-commit-lock.json
```

## 20.5 콘텐츠 권리

기준 콘텐츠는 다음 계층으로 관리한다.

| 계층 | 제품 처리 |
|---|---|
| 법률·고시·공고 등 별도 검토된 공개 규범 | 출처·버전 표시 후 기준 ID와 요구사항 구성 |
| 제품팀 독자 작성 점검규칙·설명 | 제품 저작물로 관리 |
| 공공누리·기관별 조건부 자료 | 조건에 따라 별도 팩, 상용 가능 여부 검토 |
| 국가기관·고객 제한자료 | 고객 로컬 등록, 허가·범위·만료 관리 |
| 출처·권리 불명확 자료 | 등록·활성화 금지 |

법률·고시에서 자유이용 가능한 요소가 있더라도 특정 기관의 해설서·편집물·표·예시는 별도 권리가 있을 수 있으므로 자동으로 동일 취급하지 않는다.

## 20.6 특허·FTO

상용화 전 다음을 수행한다.

- 국내 “ISMS 자동판정”, “증적 자동매핑”, “다단계 적합성 판단” 관련 특허 검색
- 독립청구항과 제품 흐름 대조
- 규칙→LLM→전문가 검토 구조의 차별점·회피설계 검토
- 외부 변리사 FTO 의견
- 핵심 자체기술의 방어출원 여부 검토

---

# 21. 오프라인 설치·업데이트·운영

## 21.1 설치 번들

```text
ksecproof-offline-bundle-1.0.0/
  manifest.json
  manifest.sig
  images/
    *.oci.tar
  packages/
    python-wheels/
    npm-tarballs/
  models/
    embeddings/
    llm/
  criteria/
    base-pack/
  licenses/
  sbom/
  install/
    preflight.sh
    install.sh
    verify.sh
    rollback.sh
  docs/
    INSTALL.md
    OPERATIONS.md
    SECURITY.md
    LICENSES.md
```

## 21.2 사전점검

설치 전 자동 검사:

- OS·아키텍처·커널
- CPU/RAM/GPU/스토리지
- container runtime
- 포트 충돌
- 시간 동기화
- 인증서·DNS
- 디스크 암호화 여부 경고
- 필요한 내부 서비스 접근
- 번들 서명·해시
- 이미지·모델·기준팩 호환성

## 21.3 설치

- 인터넷 연결을 요구하지 않는다.
- 설치 과정에서 외부 registry를 조회하지 않는다.
- 기본 계정 비밀번호를 번들에 넣지 않는다.
- 최초 관리자는 설치 시 생성하며 즉시 비밀번호를 설정한다.
- TLS 인증서를 필수로 요구하거나 명확한 개발모드만 별도 제공한다.
- 설치 완료 후 smoke test와 egress test를 실행한다.

## 21.4 업데이트

1. 번들 반입 승인
2. 서명·SBOM·CVE·라이선스 검증
3. staging 환경 사전검증
4. DB·객체 백업
5. 이미지 import
6. schema migration dry-run
7. 서비스 정지 또는 rolling 정책
8. 업데이트 적용
9. health·회귀·무결성 검사
10. 실패 시 rollback
11. 결과 감사 기록

기준팩, 모델, 애플리케이션 업데이트를 별도 번들로 분리할 수 있다.

## 21.5 롤백

- 애플리케이션 이미지 롤백
- DB schema backward compatibility 또는 백업복구
- 기준팩 활성 버전 롤백은 새 실행에만 적용
- 모델 롤백은 model registry 상태 변경
- 완료된 실행 결과를 새 버전으로 재해석하지 않음

## 21.6 백업

백업 대상:

- PostgreSQL
- Object Store
- KMS/Vault 구성 및 복구키 정책
- 서명키는 별도 보안절차
- 설치 설정·인증서
- 기준팩·모델 registry
- 감사 체크포인트

백업 세트에는 동일한 snapshot ID를 부여해 정합성을 확인한다.

## 21.7 복구

복구 후 검증:

- DB row count·schema
- Object hash sample 또는 전수 정책
- 원본→IR→run 참조 무결성
- 기준팩·모델 해시
- 감사 chain/checkpoint
- 보고서 서명
- 계정·권한
- 검색 인덱스 재생성 가능성

## 21.8 운영 Runbook

필수 runbook:

```text
설치·초기설정
계정 잠금 해제
디스크 임계치 대응
Parser worker 반복 실패
Queue 적체
DB 장애
Object Store 장애
GPU/모델 장애
기준팩 서명 실패
감사 무결성 실패
외부 egress 탐지
악성파일 탐지
백업·복구
키 회전
보존기간 파기
긴급 보안패치
```

## 21.9 지원 진단 번들

관리자는 원문 없이 다음을 내보낼 수 있다.

- 앱·서비스 버전
- 환경 사양
- 비민감 설정
- job 상태·오류코드
- parser warning 통계
- dependency/SBOM hash
- 로그의 correlation ID 범위

원본·IR·프롬프트가 포함되면 별도 명시적 승인과 마스킹이 필요하다.

---

# 22. 성공 지표와 제품 분석

## 22.1 핵심 지표

| ID | 지표 | 목표 | 산출 방식 |
|---|---|---|---|
| M-01 | 포맷별 파싱 성공률 | 주요 포맷 ≥95% | IR Schema·conformance 통과 문서/전체 |
| M-02 | Critical silent omission | 0건 | 기대 핵심블록 누락인데 ERROR warning도 없는 건 |
| M-03 | Locator 유효율 | 100% | 저장된 근거 span 역추적 성공률 |
| M-04 | EvidenceLink precision | ≥90% | direct/indirect 연결 라벨 대조 |
| M-05 | EvidenceLink recall | ≥85% | 정답 근거 연결 탐지율 |
| M-06 | Verdict macro-F1 | 단계 0 확정 | 4개 판정 클래스 평균 |
| M-07 | 위험한 false-compliant | ≤2% 목표 | 정답 partial/noncompliant를 compliant 제안 |
| M-08 | Missing evidence recall | ≥90% 목표 | 정답 누락요소 탐지 |
| M-09 | Manual review rate | ≤25% 목표 | 전체 적용통제 중 수동검토필수 |
| M-10 | Reviewer override rate | 원인별 추적 | 시스템 제안을 변경한 비율 |
| M-11 | 총 검토시간 단축 | ≥30% | 동일 범위 as-is와 비교 |
| M-12 | 외부 송신 | 0건 | 네트워크·감사로그 |
| M-13 | 기준팩 거버넌스 | 100% | 권리·승인·서명 완결률 |
| M-14 | 공급망 게이트 | 100% | SBOM·license·signature 통과 릴리스 |
| M-15 | 감사 무결성 | 100% | 체크포인트 검증 성공 |

## 22.2 Guardrail 지표

- 자동 제안 coverage
- 수동검토 원인별 분포
- 파서 warning으로 인한 미충족 오판 건수
- AI 사용 전후 정확도·시간·수동검토율
- 보고서 생성 전 미해결 항목 수
- 보완요청 왕복 횟수
- 담당자·검토자 사용자 만족도
- Finding 1건을 검토하는 중앙시간

## 22.3 As-is 측정

파일럿 전 동일한 평가 범위에서 다음을 측정한다.

- 문서 인벤토리 작성 시간
- 통제 매핑 시간
- 통제별 상세 검토 시간
- 재검토 시간
- 담당부서 보완요청 작성 시간
- 보완 왕복 횟수와 리드타임
- 보고서 작성 시간
- 검토자 간 불일치 건수

제품 사용 후 인력·통제·문서 규모를 보정해 비교한다.

## 22.4 분석 이벤트

온프레미스 제품이므로 외부 제품분석 SaaS를 사용하지 않는다. 내부 메트릭은 개인식별을 최소화하고 기관이 비활성화할 수 있다.

```text
project_created
upload_completed/rejected
run_started/completed/failed
control_viewed
source_locator_opened
system_proposal_approved/overridden
remediation_requested/resolved
report_generated/downloaded
criteria_pack_activated
integrity_check_failed
```

---

# 23. 릴리스 로드맵

## 단계 0A — 권리·현장·파서 타당성

### 목적

개발 전에 프로젝트를 막을 수 있는 세 가지 위험을 먼저 확인한다.

1. DRM 해제·반입 절차
2. 기준 콘텐츠 이용·반입 권한
3. HWP 핵심 구조 파싱 가능성

### 산출물

- 파일럿 후보 기관 1~3곳의 반입 절차 확인서
- 기본 기준팩 권리 설계 초안
- Parser Corpus 30~50건
- rhwp/kordoc 벤치마크
- DocumentIR v1.1 초안과 conformance prototype
- 핵심 화면 low-fidelity prototype
- Go/Scope-down/Stop 결정서

### 통과 기준

- 최소 1개 기관에서 승인된 비DRM 증적 반입 가능
- 기본 기준팩을 적법하게 구성할 경로 확인
- HWP/HWPX 핵심 문서의 critical text·table·locator가 제품 가설을 지지
- silent critical omission을 warning으로 전환할 수 있음

## 단계 0B — 알파 기반

### 범위

- 프로젝트·증적 인벤토리
- 안전업로드
- ParserAdapter·DocumentIR
- Fact 추출
- 기준팩 import·검증·서명 prototype
- 규칙엔진 core
- Parser Corpus 100건
- Assessment Case 20묶음

### 종료 기준

- 파서·IR conformance 목표
- P0 핵심 규칙 20개 이상
- 기본 criteria pack skeleton
- end-to-end CLI 또는 최소 UI

## 단계 1 — 규칙 중심 MVP

### 범위

- 전체 프로젝트 UI
- 통제 매트릭스·원문 뷰어
- EvidenceLink 수동·규칙 후보
- R-DOC/R-EVD/R-XDOC P0
- ControlAssessment·Finding·ReviewDecision
- PDF/HTML/JSON 보고서
- 감사로그·실행 매니페스트
- LLM 비활성 완전 동작

### 핵심 지표

- M-01, M-02, M-03
- 위험한 false-compliant 초기 기준
- 규칙 전용 검토시간 단축

## 단계 2 — 로컬 AI 보조

### 범위

- 임베딩·하이브리드 검색
- LLM evidence relevance·contradiction
- prompt injection guard
- model/prompt registry
- 선택적 자동화 평가

### 출시 조건

AI가 규칙 전용 대비 다음 중 하나를 유의미하게 개선해야 한다.

- EvidenceLink recall 증가
- 수동검토율 감소
- 검토시간 감소

동시에 위험한 false-compliant와 외부송신 기준을 악화시키지 않아야 한다.

## 단계 3 — 기관 파일럿·보안강화

- 3개 조직 또는 동등한 다양성의 파일럿
- As-is/To-be 측정
- 보안성 테스트
- 오프라인 설치·업데이트·복구
- SBOM·라이선스·서명 체계
- 운영 runbook
- 사용자 교육자료
- 최종 go/no-go

## 단계 4 — P1 확장

- OCR
- 엔티티 해소
- LDAP/SSO/MFA
- 기준팩 편집기·diff
- 외부 API
- 증적 체인 그래프
- 이전 심사 차분

## 단계 5 — P2 확장

- HWPX 기관양식 보고서
- GRC·전자결재·SIEM 연동
- 지속 증적 수집
- 멀티노드·HA
- 컨설팅 조직용 논리 멀티테넌시 검토

---

# 24. 개발 구조 제안

## 24.1 저장소 구조

```text
ksecproof/
  apps/
    web/
    api/
    worker-parser-python/
    worker-parser-node/
    worker-rule/
    worker-ai/
  packages/
    document-ir-schema/
    criteria-pack-schema/
    rule-dsl/
    api-contracts/
    report-templates/
    security-common/
  adapters/
    rhwp-adapter/
    kordoc-adapter/
    object-store-adapter/
    model-provider-adapter/
  criteria-packs/
    base-ismsp-compatible/
  tests/
    parser-corpus-manifest/
    conformance/
    assessment/
    adversarial/
    performance/
  deploy/
    compose/
    offline-bundle/
    seccomp/
    network-policy/
  docs/
    architecture/
    adr/
    operations/
    security/
    licenses/
```

## 24.2 핵심 모듈 경계

- parser source code를 API 서비스에 직접 import하지 않는다.
- parser worker는 IR 또는 ParseArtifact만 반환한다.
- rule engine은 원본 파일에 접근하지 않는다.
- AI worker는 후보 span text와 ID만 받는다.
- report service는 승인된 평가 snapshot만 읽는다.
- criteria authoring과 runtime evaluation을 분리한다.

## 24.3 ADR 필수 주제

```text
ADR-001 Parser strategy and ownership
ADR-002 DocumentIR canonicalization
ADR-003 Queue choice
ADR-004 Object storage choice
ADR-005 Local model runtime
ADR-006 Criteria content rights model
ADR-007 Audit immutability design
ADR-008 Encryption and key hierarchy
ADR-009 OCR stack and licenses
ADR-010 Report renderer
ADR-011 Deployment profiles
ADR-012 Data retention and deletion
```

## 24.4 코드 품질 게이트

- formatting/lint/type check
- unit/contract tests
- coverage 기준은 모듈별 설정하되 핵심 상태·규칙 엔진은 branch coverage 강화
- SAST
- dependency/CVE/license scan
- container scan
- secret scan
- SBOM
- artifact signing
- reproducible build 가능 범위 검증
- golden regression

---

# 25. 운영·사용 정책

## 25.1 시스템 결과 사용정책

- 시스템 제안만으로 외부 제출물을 확정하지 않는다.
- `REVIEW_APPROVED`가 아닌 통제는 보고서에 상태를 명시한다.
- 사용자 교육에서 “충족”은 공식 심사 결과가 아니라 내부 사전점검 용어임을 강조한다.
- 근거를 읽지 않고 일괄 승인하는 행위를 막기 위해 위험 통제는 근거 열람 후 승인하도록 구성할 수 있다.

## 25.2 기준팩 관리정책

- 활성화 전 maker-checker
- 기준팩 변경은 semver와 changelog
- 제한 기준팩은 승인 만료 알림
- 해설·예시를 복사해 넣기 전 권리 검토
- 기준팩 테스트와 서명 없는 운영 금지
- 고객 기준팩을 제품 개발 데이터로 재사용하지 않음

## 25.3 모델 관리정책

- 승인 모델만 운영
- 모델 라이선스·가중치 hash·benchmark 필수
- runtime download 금지
- 모델 변경 시 회귀평가
- 폐기 모델의 과거 실행 재현을 위해 artifact 보존정책 정의
- 문서·프롬프트로 추가학습하지 않는 것을 P0 기본으로 함

## 25.4 사용자 교육

- 증적 버전과 논리 Evidence 구분
- DRM·암호 파일 처리
- 자동 분류 수정법
- 시스템 제안과 최종 검토 차이
- locator 뷰어 사용
- 보완요청과 새 버전 제출
- 보고서 민감정보 검토
- 제한 기준팩 취급
- 사고·오탐 신고

---

# 26. 리스크 레지스터

| ID | 리스크 | 영향 | 가능성 | 등급 | 조기 신호 | 대응 |
|---|---|---:|---:|---:|---|---|
| R-01 | DRM으로 원본 반입 불가 | 도입 차단 | 높음 | 최상 | 파일럿 문서 다수가 DRM_BLOCKED | 단계 0A에서 기관 절차 확인, 우회 금지, 대상기관 축소 |
| R-02 | 제한 기준팩 반입 심의 실패 | 국정원 기능 불가 | 높음 | 상 | 승인문서 확보 불가 | 기본 ISMS-P 호환 기능 독립, 고객 로컬 팩 분리 |
| R-03 | 기준 콘텐츠 상용 이용권 불명확 | 배포 중단 | 중 | 최상 | rights manifest 미완료 | 법령·고시+독자작성 기본팩, 법무검토 게이트 |
| R-04 | 파서 critical silent omission | 위험한 오판 | 중 | 최상 | 수동 대조에서 누락 발견 | 이중파싱, warning, render 검사, gate |
| R-05 | 파서 binding 유지보수 중단 | 업그레이드 정체 | 중 | 상 | release·issue 정체 | adapter 격리, 내부 mirror, 대체 경로 |
| R-06 | 이중파싱 성능비용 | 목표시간 미달 | 높음 | 중 | parse 단계가 전체의 대부분 | production risk-based shadow parse P1 |
| R-07 | 표·도형 locator 부정확 | 검토 불신 | 중 | 상 | 근거 클릭 위치 오류 | locator gate, fallback text view, 수동검토 |
| R-08 | 규칙 과도한 일반화 | 오탐 증가 | 높음 | 상 | override rate 증가 | 증적유형·통제별 범위, fixture, rule disable |
| R-09 | 기준 해석 편차 | 라벨·판정 불안정 | 높음 | 상 | kappa <0.7 | 판정가이드, scope 축소, 전문가 조정 |
| R-10 | LLM 무관근거 선택 | 위험한 충족 | 중 | 최상 | direct evidence precision 저하 | span allowlist, rule-first, human review |
| R-11 | Prompt injection | 정책 우회 | 중 | 상 | 공격 fixture 실패 | no tools, schema, adversarial tests |
| R-12 | 수동검토율 과다 | 가치 상실 | 높음 | 상 | M-09 초과 | 원인별 개선, UI 시간 최적화, 범위 재설계 |
| R-13 | 정확도만 높고 coverage 낮음 | 과장된 성능 | 중 | 상 | selective accuracy만 높음 | coverage·manual rate 동시 공개 |
| R-14 | 실제 검토시간 미감소 | 사업 가설 실패 | 중 | 최상 | 파일럿 M-11 미달 | 기능 추가보다 워크플로·범위 재설계 |
| R-15 | 민감정보 보고서 반출 | 보안사고 | 중 | 최상 | 다운로드·반출 증가 | 분류·경고·워터마크·감사·승인 |
| R-16 | DB 관리자 감사로그 변조 | 신뢰 상실 | 낮음 | 상 | checkpoint mismatch | 외부 서명 체크포인트·WORM |
| R-17 | 키 손실 | 데이터 복구 불가 | 낮음 | 최상 | backup key 검증 실패 | key backup·복구훈련·split custody |
| R-18 | 오프라인 패치 지연 | 취약점 노출 | 높음 | 상 | CVE SLA 초과 | 정기 번들, 긴급 패치 절차, compensating control |
| R-19 | AV 정의 노후 | 검사 형식화 | 중 | 중 | signature age 초과 | UI 경고·운영 게이트·오프라인 갱신 |
| R-20 | OSS 금지 라이선스 유입 | 배포 제약 | 중 | 상 | scan에서 AGPL/unknown | CI block, SBOM, 법무 승인 |
| R-21 | 모델 라이선스 변경 | AI 기능 중단 | 중 | 상 | model card 변경 | artifact lock, 신규 버전 재검토 |
| R-22 | 특허 침해 주장 | 사업 리스크 | 낮음 | 상 | 유사 특허 발견 | FTO, 회피설계, 기록 |
| R-23 | 스캔 PDF 비율 과다 | P0 자동화율 저하 | 높음 | 상 | OCR_REQUIRED 비율 증가 | P1 OCR 우선순위 상향, 파일럿 조건 조정 |
| R-24 | 기관별 양식 편차 | 규칙 재사용 저하 | 높음 | 중 | Fact extraction conflict | parser/Fact fixture 확대, 사용자 mapping |
| R-25 | 기준 개정 빈도 | 결과 노후화 | 중 | 상 | 공식 개정 공지 | 기준팩 lifecycle·diff·재평가 |
| R-26 | 프로젝트 ACL 오류 | 교차프로젝트 유출 | 낮음 | 최상 | 보안테스트 실패 | object-level authz, tenant test |
| R-27 | 벡터 인덱스 필터 누락 | 데이터 유출 | 낮음 | 최상 | 다른 프로젝트 span 검색 | mandatory filter, integration tests |
| R-28 | 백업은 있으나 복구 불가 | 장기 장애 | 중 | 상 | 복구훈련 실패 | 정기 restore rehearsal |
| R-29 | 제품이 공식 도구로 오인 | 법적·평판 | 중 | 상 | 마케팅·보고서 표현 | 강제면책, 상표정책, 교육 |
| R-30 | 골든 코퍼스 권리·개인정보 문제 | 개발 중단 | 중 | 상 | 반입 승인 미비 | 승인·비식별·합성·접근통제 |

---

# 27. 미결 사항과 결정 시점

| ID | 질문 | 기본 가정 | 결정 시점 | 담당 |
|---|---|---|---|---|
| Q-01 | 주 구매자는 기관인가 컨설팅사인가 | 기관 단일테넌트 우선 | 0A | 사업 |
| Q-02 | 기본 기준팩의 정확한 현행 버전·범위 | 현행 공식 구조와 대조 | 0A | 기준/법무 |
| Q-03 | 기준 해설을 어느 수준까지 독자 작성할 것인가 | 요구요소·점검규칙 중심 | 0B | 기준 |
| Q-04 | 기관 제한 기준팩 승인 절차 | 고객 로컬 승인문서 필요 | 0A | 사업/보안 |
| Q-05 | rhwp/kordoc 정확한 버전 조합 | 벤치마크 후 고정 | 0A | 기술 |
| Q-06 | PDF 파서와 렌더러 | kordoc 기본, optional 분리 | 0A | 기술/라이선스 |
| Q-07 | Queue 구현 | 단일 노드 운영 단순성 우선 | 0B | 아키텍처 |
| Q-08 | Object Store | 기관 표준 우선 | 0B | 인프라 |
| Q-09 | 로컬 LLM·임베딩 모델 | 상용허용·한국어·오프라인 기준 | 단계 2 | AI/법무 |
| Q-10 | GPU 없는 기관을 지원할 것인가 | 규칙전용 Profile S 제공 | 단계 2 | 제품 |
| Q-11 | P1 OCR 전처리 스택 | AGPL 제외, LGPL 구조 검토 | P1 전 | 기술/법무 |
| Q-12 | 관리자·기준승인 역할 분리 가능성 | 별도 계정 원칙 | 파일럿 | 운영 |
| Q-13 | 보존기간 기본값 | 기관 설정 필수 | 단계 1 | 보안/법무 |
| Q-14 | 감사 체크포인트 저장소 | 별도 WORM 또는 보안로그 | 0B | 보안 |
| Q-15 | 외부 컨설턴트 반출권한 | 기본 차단 | 파일럿 | 사업/보안 |
| Q-16 | 결과 terminology | 내부 `충족` 사용, 공식 아님 | UAT | 제품/법무 |
| Q-17 | 데이터셋 실제문서 비율 | 승인 가능 범위 최대 | 0A | 데이터 |
| Q-18 | 위험한 false-compliant 허용한도 | 2% 목표 | 0B 전문가 합의 | 품질/기준 |
| Q-19 | HWPX 보고서 필요성 | P2 | 파일럿 | 제품 |
| Q-20 | 다기관 논리 멀티테넌시 | P0 제외 | P2 검토 | 제품/보안 |

---

# 28. 단계 0 의사결정 체크리스트

## 28.1 현장·업무

- [ ] 실제 증적 30건 이상을 합법적으로 확보할 수 있는가
- [ ] DRM 해제 또는 승인된 사본 반입 절차가 있는가
- [ ] 파일럿 실무자와 검토자가 참여 가능한가
- [ ] As-is 검토시간을 측정할 수 있는가
- [ ] 공식 심사 결과와 내부 라벨 차이를 설명할 전문가가 있는가

## 28.2 기준·권리

- [ ] 기본 기준팩 출처 목록이 작성됐는가
- [ ] 각 출처의 상용·변경·재배포 가능 여부가 검토됐는가
- [ ] 제3자 안내서 문장을 무단 복사하지 않는가
- [ ] 제한 기준팩의 고객 로컬 등록 절차가 승인 가능한가
- [ ] CriteriaPack rights schema가 구현 가능한가

## 28.3 파서

- [ ] HWP/HWPX 주요 문서에서 표·도형·각주가 추출되는가
- [ ] locator가 검토 UI에 충분한가
- [ ] 파서가 놓친 요소를 warning으로 알 수 있는가
- [ ] 이중파싱 결과를 정렬·비교할 수 있는가
- [ ] 파서 worker를 완전 격리할 수 있는가
- [ ] 실제 runtime 의존성 라이선스가 허용 가능한가

## 28.4 제품가설

- [ ] 규칙만으로도 가치 있는 20개 이상 점검을 정의할 수 있는가
- [ ] 근거 뷰어가 사람이 다시 찾는 시간을 줄이는가
- [ ] 증적 누락과 시스템 실패를 분리한 UX가 이해되는가
- [ ] 수동검토율이 허용 범위인가
- [ ] 제품이 GRC 전면 대체 없이 독립 가치를 갖는가

## 28.5 Go/Scope-down/Stop

### Go

모든 최상위 gate가 통과하고, 규칙 중심 MVP만으로도 시간 절감 가능성이 확인됨.

### Scope-down

- 국정원 기준팩 반입 실패 → ISMS-P 호환 기본팩만 진행
- AI 품질 미달 → 규칙·검색·근거뷰어 제품으로 진행
- OCR 라이선스·품질 미달 → 텍스트형 문서만 지원
- HWP 도형 한계 → 지원문서 유형을 명시하고 수동검토 워크플로 강화

### Stop

- 대부분 증적이 승인된 방식으로 반입 불가
- 기준 콘텐츠의 합법적 제품화 경로 부재
- 핵심 HWP 문서에서 silent omission을 통제할 수 없음
- 파일럿에서 검토시간 단축 가능성이 없음

---

# 29. 용어집

| 용어 | 정의 |
|---|---|
| ISMS-P 호환 기준팩 | 공식 체계의 통제 구조와 연계하되, 권리가 확인된 규범과 독자 작성 규칙으로 구성한 내부 사전점검 팩 |
| 기관 전용 기준팩 | 이용권한과 기관 승인을 증빙하고 해당 인스턴스에서만 사용하는 제한 팩 |
| AssessmentProject | 범위·기간·기준팩을 고정한 평가 프로젝트 |
| Evidence | 논리적인 증적 항목 |
| EvidenceVersion | 실제 업로드 파일의 특정 버전 |
| ParseArtifact | 파서가 직접 생성한 원시 산출물 |
| DocumentIR | 제품 표준 중간표현 |
| Fact | IR에서 추출·정규화한 날짜·버전·승인·수치 등 |
| EvidenceLink | 통제와 증적 구간의 관련성 연결 |
| ControlAssessment | 통제와 증적묶음에 대한 시스템 제안·사람 검토 결과 |
| Finding | 구체적인 누락·불일치·품질문제·주의사항 |
| Applicability | 통제가 평가범위에 적용되는지 여부 |
| Verdict | 충족·부분충족·미충족·판단불가 |
| ReviewState | 시스템제안·수동검토필수·검토승인·검토변경 |
| ParseState | 문서 처리 진행·실패·OCR·DRM 상태 |
| Locator | 근거의 원본 문서 내 위치 |
| Provenance | 어떤 파일·파서·구간에서 데이터가 생성됐는지에 대한 출처 |
| CriteriaPack | 통제·증적요구·규칙·권리·테스트·서명을 포함한 실행 패키지 |
| ExecutionManifest | 실행 재현에 필요한 모든 버전·해시의 봉인 목록 |
| Selective accuracy | 시스템이 자동 제안한 영역에서의 정확도 |
| Coverage | 전체 대상 중 시스템이 자동 제안한 비율 |
| Silent omission | 파서가 내용을 누락하고도 경고를 만들지 않은 상태 |
| FTO | Freedom to Operate. 특허 침해 가능성 검토 |

---

# 부록 A. ControlAssessment 예시

```json
{
  "assessment_id": "ca-001",
  "run_id": "run-001",
  "control_id": "2.5.4",
  "applicability": {
    "value": "APPLICABLE",
    "reason": "평가범위 시스템에서 사용자 계정을 운영함",
    "reviewed": true
  },
  "system_proposal": {
    "verdict": "PARTIAL",
    "review_state": "MANUAL_REVIEW_REQUIRED",
    "decision_confidence": 0.76,
    "confidence_components": {
      "parser_quality": 0.8,
      "locator_validity": 1.0,
      "retrieval_support": 0.9,
      "evidence_completeness": 0.7,
      "semantic_agreement": 0.95
    }
  },
  "evidence_links": ["link-policy", "link-result"],
  "findings": ["finding-no-approval", "finding-missing-remediation"],
  "review_decision": null
}
```

# 부록 B. Finding 예시

```json
{
  "finding_id": "f-001",
  "run_id": "run-001",
  "control_id": "2.5.4",
  "type": "UNAPPROVED_DOCUMENT",
  "severity": "MEDIUM",
  "status": "OPEN",
  "title": "접근권한 검토 결과의 승인 완료 여부를 확인할 수 없음",
  "message_template_id": "R-DOC-003.A2",
  "evidence_version_id": "ev-v2",
  "source_span_ids": ["span-789"],
  "locator": {
    "format": "hwpx",
    "section_index": 0,
    "paragraph_index": 8,
    "table": {"table_index": 0, "row": 1, "col": 3}
  },
  "raw_quote": "검토   승인",
  "missing_elements": ["approver identity", "approval date or signature"],
  "rule_results": ["R-DOC-003@1.0.0"],
  "review_state": "MANUAL_REVIEW_REQUIRED"
}
```

# 부록 C. 보고서 JSON 최소 스키마

```json
{
  "report_version": "1.0",
  "report_id": "uuid",
  "status": "DRAFT",
  "project": {},
  "disclaimer": "...",
  "execution_manifest_hash": "...",
  "summary": {
    "applicable": 95,
    "not_applicable": 6,
    "compliant": 40,
    "partial": 30,
    "non_compliant": 15,
    "undetermined": 10,
    "manual_review_required": 12
  },
  "control_assessments": [],
  "findings": [],
  "parser_exceptions": [],
  "generated_at": "...",
  "sha256": "...",
  "signature": "..."
}
```

# 부록 D. P0 완료 정의(Definition of Done)

P0는 단순히 기능 화면이 존재한다고 완료되지 않는다. 다음을 모두 만족해야 한다.

- [ ] 단계 0 권리·DRM·파서 게이트 통과
- [ ] DocumentIR v1.1 schema와 conformance suite 공개 범위 확정
- [ ] 주요 포맷 parser corpus 목표 달성
- [ ] Critical silent omission 0
- [ ] 기본 CriteriaPack rights·승인·서명 완결
- [ ] P0 규칙과 fixture 통과
- [ ] ControlAssessment·Finding·ReviewDecision 상태머신 검증
- [ ] 근거 locator 100% 역추적
- [ ] LLM 비활성 end-to-end 동작
- [ ] 사용 시 LLM guard 테스트 통과
- [ ] 보안테스트 고위험 결함 0
- [ ] egress 0 검증
- [ ] SBOM·라이선스·NOTICE·이미지 서명 완료
- [ ] 백업·복구 리허설 성공
- [ ] 파일럿 사용자 UAT 완료
- [ ] 강제 면책문구와 상표정책 적용
- [ ] 운영·장애·업데이트 runbook 완성
- [ ] 출시 게이트 승인 기록

---

# 최종 제품 판단

K-SecProof의 성공 가능성은 “LLM이 보안 인증을 판정하는가”가 아니라 다음 세 가지에 달려 있다.

1. **HWP/HWPX의 핵심 근거를 조용히 놓치지 않고 위치까지 보존하는가**
2. **통제별 요구 증적과 정규화 가능한 불일치를 결정적 규칙으로 재현하는가**
3. **사람이 원문을 빠르게 확인하고 변경사유를 남기는 검토 흐름을 실제로 단축하는가**

따라서 P0의 핵심은 거대한 AI 컨설팅 기능이 아니다. 안전한 문서 반입, Canonical DocumentIR, Fact, CriteriaPack, 규칙엔진, 근거 뷰어, 검토이력, 오프라인 운영이 먼저다. 로컬 LLM은 이 기반이 검증된 뒤 증적 후보 매핑과 의미적 모순 탐지에 제한적으로 추가한다.
