# 기능별 사용 기술 · 작동 원리 · 핵심 알고리즘

발표자료용 메모. 기능을 구현할 때마다 해당 섹션을 추가한다.

## 항목 정의 및 CIS 매핑 (STEP 1)
- **기술**: JSON 스키마 설계, PyMuPDF(PDF 파싱)
- **원리**: CIS PDF 1,030페이지 전체를 로드하지 않고, TOC 텍스트를 정규식으로 파싱해 번호→페이지 매핑표를 만든 뒤 필요한 페이지 범위만 추출. 가중치/CIS 번호를 코드에 하드코딩하지 않고 전부 JSON에서 런타임 집계.
- **검증**: pytest로 항목 수·가중치·위험도 분포가 원본 계획서와 일치하는지 자동 검증.

## 로컬 진단 엔진 (STEP 2)
- **기술**: Python `subprocess`(인자 리스트, `shell=False`), `abc.ABC` 기반 실행기 추상화, 정규식 파싱.
- **핵심 알고리즘**:
  - 실행기(`CommandExecutor`) 인터페이스 하나로 로컬 실행(`LocalLinuxExecutor`)과 추후 SSH 원격 실행(STEP 6)이 **동일한 체크 함수**를 공유한다 — 체크 로직은 "어떻게 명령을 보내는지"를 몰라도 된다.
  - 각 진단 항목은 `check_id` 문자열로 `engine/registry.py`의 허용 목록에서만 함수를 조회한다. JSON의 문자열이 곧바로 실행되는 경로는 없다(명령 인젝션 방지).
  - 여러 CIS 하위 항목을 묶는 자체 항목은 `combine_sub_results()`로 판정한다: FAIL 우선 → REVIEW → PASS (docs/DATA_MODEL.md 3절 규칙 그대로 구현).
  - SSH 설정은 단순 `grep`이 아니라 `sshd -T`(유효 설정, Include/Match 반영)로 조회 — CIS 원문이 권고하는 방식.
  - 전체 파일시스템을 순회하는 2개 항목(소유자 없는 파일, world-writable)은 `timeout` 명령으로 타임아웃을 걸고, 타임아웃 시 `REVIEW(UNSUPPORTED)`로 처리 — 검사하지 못한 범위를 안전으로 판정하지 않는다.
  - 점수 계산(`engine/scoring.py`)은 가중치 상수를 전혀 하드코딩하지 않고 매번 JSON에서 합산.
- **검증**:
  - pytest 34개(가상 MockExecutor로 PASS/FAIL/REVIEW 각 경로, 권한 부족 시 오판정 방지 포함) 전부 통과.
  - 실제 Linux(WSL Ubuntu, CIS 20.04 대상은 아니므로 판정 결과 자체는 참고용) 환경에서 25개 항목 전체를 크래시 없이 실행 — 배선(wiring) 검증 목적의 스모크 테스트. 실제 CIS 판정 검증은 STEP 3의 Ubuntu 20.04.6 VM에서 수행한다.

## Flask 대시보드 + SQLite (STEP 4)
- **기술**: Flask Blueprint, Jinja2, SQLite(`sqlite3`, FK 제약), 앱 팩토리 패턴(`create_app()`).
- **핵심 설계**:
  - `db/schema.sql`에 `is_real_target` 플래그를 두어 실제 VM 결과와 단위테스트/가상 데이터를 스캔 레코드 단위로 명확히 구분(요구사항 #5/#9에 대응).
  - SSH 개인키는 **경로만** DB에 저장하고 키 내용·비밀번호·해시는 어디에도 저장하지 않음.
  - 모든 버튼(서버 등록, 호스트 키 등록, 서버/웹 진단 실행)이 실제 라우트에 연결되어 동작(장식용 버튼 없음).
  - 점수 미산출(N/A)은 템플릿에서 `score is none` 분기로 명시적으로 표시 — 0점/100점으로 대체 금지.
  - 모든 페이지 하단에 "이 점수는 CIS 공식 인증 점수나 실제 침해 확률이 아니다"라는 고정 안내문 표시.
- **검증**: `tests/test_database.py`(2개), `tests/test_flask_app.py`(4개, 연결 불가 호스트에서도 500 없이 처리되는지 포함) 전부 통과.

## 웹 보안 진단 8개 항목 (STEP 5)
- **기술**: `requests`(HTTP 헤더 조회), `ssl`/`socket`(TLS 버전 협상, 인증서 파싱), `cryptography`(DER 인증서 직접 파싱).
- **핵심 알고리즘**:
  - 서버 진단과 동일하게 `SubCheckResult`/`combine_sub_results`를 그대로 재사용해 `ItemResult` 형태를 통일 — DB 저장·대시보드 렌더링 코드를 서버/웹 공용으로 유지.
  - WEB-02(구버전 TLS)는 `ssl.SSLContext(PROTOCOL_TLSv1/_1)`로 명시적 버전 핸드셰이크를 시도해 서버가 거부하는지 확인한다. 이 점검 PC의 OpenSSL 빌드 자체가 TLS1.0/1.1 클라이언트를 지원하지 않으면 "서버가 막았다"고 단정하지 않고 `REVIEW(UNSUPPORTED)`로 남긴다.
  - WEB-03(인증서 유효기간)은 `verify_mode=CERT_NONE`으로 접속하면 `ssl.getpeercert()`가 빈 dict를 반환하는 점을 피하기 위해, 받은 인증서의 DER 바이트를 `cryptography.x509`로 직접 파싱해 만료일을 읽는다. 이렇게 하면 자체 서명 인증서라도 만료일 확인과 신뢰 체인 검증(별도의 기본 컨텍스트 연결)을 독립적으로 수행할 수 있다.
  - WEB-07(쿠키 속성)은 Set-Cookie 자체가 없으면 PASS가 아니라 `REVIEW(NOT_APPLICABLE)`로 — 점검 대상이 없을 뿐 안전이 증명된 게 아니라는 설계 원칙을 그대로 구현.
  - HTTP→HTTPS 리다이렉트(WEB-01)는 등록된 호스트가 아닌 곳으로의 리다이렉트를 자동으로 따라가지 않고 REVIEW로 남겨 의도치 않은 외부 요청을 막는다.
- **검증**: `tests/web_test_server.py`에 로컬 전용 HTTP(S) 테스트 서버(자체 서명 인증서 자동 생성 포함)를 만들고, `tests/test_web_checks.py` 21개로 8개 항목의 PASS/FAIL/REVIEW 대표 경로를 전부 통과 확인(가상 데이터). **실제 nginx/VM 대상 검증은 STEP 3 VM 구축 완료 후 별도로 수행.**
- Flask 라우트 `/servers/<id>/scan_web`을 추가해 등록된 서버의 host를 대상으로 웹 8개 항목을 실행하고, 서버 진단과 별개의 `scan_type='web'` 레코드로 저장(점수 절대 합산 안 함).

## 설정 변경 감시 · 다중 서버 · 조치 전후 비교 · 성능 자동화 (STEP 6, VM 없이 선행 구현)
- **설정 변경 감시** (`engine/baseline.py`): `server_items.json`의 `related_files`를 그대로 재사용해 감시 대상 파일 목록을 하드코딩 없이 뽑아낸다. `*.conf`/디렉터리 패턴은 `find`로 실제 파일 목록을 먼저 조회한 뒤 각각 SHA-256(`sha256sum`)·권한·소유자·그룹을 스냅샷으로 찍는다. 기준선은 `capture_baseline` 라우트(관리자가 버튼을 눌러야만 저장)로만 갱신되고, `check_baseline`은 저장된 기준선과 현재 상태를 읽기 전용으로 비교만 한다 — 어느 쪽도 파일을 수정하지 않는다. 변경이 감지되면 `affected_item_ids()`로 영향받는 진단 항목만 추려 전체 재검사를 피한다.
- **다중 서버 관리** (`engine/multi_server.py`): 등록된 서버를 리스트로 받아 `for` 루프로 하나씩(동시 실행 아님) `SSHExecutor`를 새로 만들어 접속한다. 한 서버가 연결 실패해도 `run_item`/`run_all` 자체가 예외를 던지지 않고 REVIEW/ERROR로 흡수하도록 이미 설계되어 있어(STEP 2), 다음 서버 처리가 막히지 않는다.
- **조치 전후 비교** (`engine/comparison.py`): 두 scan_id의 `scan_results`를 `item_id` 기준으로 맞춰 판정 등급(FAIL<REVIEW<PASS)을 비교해 개선/퇴보/변화없음을 분류한다. DB 조회 없이 순수 함수로 구현해 단위 테스트가 가볍다.
- **성능 평가 자동화** (`scripts/measure_performance.py`): DB의 `scans.duration_ms`를 `is_real_target`별로 분리 집계해 CSV/JSON/Markdown을 `artifacts/performance/`에 저장한다. **스크립트가 숫자를 생성하지 않고, 이미 실행된 진단의 실측치만 집계** — DB가 비어 있으면 "측정된 스캔 없음"을 그대로 출력한다(가짜 수치 생성 금지 원칙 반영).
- **검증**: `tests/test_baseline.py` 14개, `tests/test_comparison.py` 6개, `tests/test_multi_server.py` 2개(127.0.0.1의 닫힌 포트로 "연결 실패 시에도 다음 서버로 진행"을 검증), `tests/test_measure_performance.py` 5개 — 전부 가상 데이터/로직 테스트로 통과. **실제 VM 대상 기준선 캡처·변경 감지·다중 서버 접속은 STEP 3 VM 완료 후 별도 검증 필요.**

(이후 STEP마다 추가)
