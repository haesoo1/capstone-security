# CIS Benchmark 기반 서버 보안설정 자동 진단·스코어링 도구

Ubuntu 서버의 보안 설정을 CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 기준으로 자동 진단하고,
PASS/FAIL/REVIEW 판정과 가중치 기반 점수로 시각화하는 캡스톤 프로젝트입니다.

> 이 도구가 산출하는 점수는 **CIS 공식 인증 점수가 아니며, 실제 침해 확률을 의미하지도 않습니다.**
> 본 프로젝트가 정의한 가중 준수 지표입니다. 모든 화면 하단에 동일한 안내가 고정 표시됩니다.

## 개발 목적

- 서버 보안 설정을 사람이 명령어로 하나씩 확인하던 작업을 CIS Benchmark 항목 기준으로 자동 실행하고,
  항목별 판정 근거(현재값·기대값)를 함께 기록합니다.
- 확인할 수 없는 항목은 PASS로 처리하지 않고 REVIEW(사유 포함)로 남겨, 점수와 함께 커버리지(실제 판정한 비율)를 표시합니다.
- 진단 결과를 SQLite에 저장해 조치 전후 비교, 진단 이력 조회, 설정 파일 변경 점검에 사용합니다.
- 서버 진단(25개 항목)과 별도로 웹 서버의 HTTPS·보안 헤더 설정(8개 항목)을 점검합니다.
  웹 항목은 CIS가 아니라 OWASP Secure Headers / Mozilla TLS 권고를 기준으로 합니다.

## 지원 환경

- **OS (진단 도구 실행 PC)**: Windows 10/11, Python 3.10 이상
- **진단 대상 서버**: Ubuntu Server 20.04 LTS (CIS 20.04 Benchmark 기준 항목 25개)
  - 다른 배포판/버전도 실행은 되지만 일부 항목의 설정 경로·기본값이 맞지 않을 수 있습니다.
- **네트워크**: 진단 도구 실행 PC → 대상 서버 SSH(기본 22번) 포트 접속 가능해야 함.
  웹 보안 진단(8개 항목)을 쓰려면 대상 서버의 80/443 포트도 접근 가능해야 합니다.
- **SSH 접속 조건**:
  1. 대상 서버에 공개키가 등록된 SSH 계정(각자 별도 계정 권장, root 직접 로그인 비권장)
  2. 로컬에 보관한 개인키 파일 경로
  3. 최초 접속 시 대시보드의 "호스트 키 등록" 버튼으로 TOFU(Trust-On-First-Use) 방식 등록
  4. 일부 항목(`sshd -T` 등 설정 조회)은 최소 권한 sudo가 있어야 REVIEW 대신 정확한 PASS/FAIL이 나옵니다
     (예: `/etc/sudoers.d/`에 `labadmin ALL=(root) NOPASSWD: /usr/sbin/sshd -T` 한 줄만 추가)

## 사용 기술 및 시스템 구조

| 구분 | 사용 기술 (`requirements.txt` 기준 버전) |
|---|---|
| 언어 | Python 3.10 이상 |
| 웹 대시보드 | Flask 3.0.3 (앱 팩토리 + Blueprint), Jinja2 템플릿, 인라인 SVG 그래프(외부 CDN 없음) |
| 원격 실행 | paramiko 3.4.1 (SSH 키 인증, TOFU 호스트 키 등록 후 `RejectPolicy`) |
| 웹 진단 | requests 2.32.3, Python `ssl`/`socket`, cryptography 43.0.0 (인증서 파싱) |
| 저장소 | SQLite (`db/schema.sql`: servers, scans, scan_results, baseline_files, baseline_changes) |
| 테스트 | pytest 8.3.2 (MockExecutor, 로컬 테스트 HTTP(S) 서버) |

```
브라우저 ──> Flask 대시보드 (127.0.0.1:5000, app/)
                │
                ├─ 진단 엔진 (engine/)
                │    ├─ data/definitions/*.json 에서 항목·가중치·CIS 번호 로드
                │    ├─ registry.py 허용 목록의 check_id 함수만 실행
                │    └─ 실행기: SSHExecutor(원격) / LocalLinuxExecutor / WslExecutor
                │               └──> 진단 대상 Ubuntu 서버 (읽기 전용 명령)
                │
                ├─ 웹 진단 (engine/checks/web.py) ──> 대상 서버 80/443 포트
                │
                └─ SQLite (db/capstone.sqlite3) : 서버·진단 결과·기준선 저장
```

- 판정: PASS / FAIL / REVIEW. REVIEW 사유는 MANUAL, PERMISSION_DENIED, NOT_APPLICABLE, UNSUPPORTED, ERROR.
- 점수 = PASS 가중치 합 ÷ (PASS + FAIL 가중치 합) × 100. 가중치는 위험도 상 3 / 중 2 / 하 1.
- 커버리지 = (PASS + FAIL 항목 수) ÷ 적용 항목 수.
- 자세한 설계는 `docs/DATA_MODEL.md`, `docs/TECH_NOTES.md`, 항목별 CIS 번호는 `docs/CIS_MAPPING.md` 참고.

## 설치 및 실행 (Windows)

### 처음 받았을 때

```powershell
git clone https://github.com/haesoo1/capstone-security.git
cd capstone-security
start.bat
```

`start.bat`이 가상환경 생성, `requirements.txt` 설치, Flask 서버 실행을 순서대로 처리합니다.
브라우저에서 **http://127.0.0.1:5000** 으로 접속하세요.

### 수동으로 실행하는 경우

```powershell
python -m venv venv
venv\Scripts\pip install -r requirements.txt
venv\Scripts\python run.py
```

### 테스트 실행

```powershell
venv\Scripts\python -m pytest tests/ -v
```

가상 데이터(MockExecutor, 로컬 테스트 HTTP(S) 서버)만 사용하는 단위 테스트로, 실제 서버에 접속하지 않습니다.

- `tests/test_baseline_hash_helper_security.py`(10개)는 해시 헬퍼 스크립트를 실제 bash로 실행해 검증하며,
  Windows + WSL 환경을 기준으로 작성되었습니다. 실행 가능한 셸이 없으면 자동으로 건너뜁니다.

## 서버 등록 및 보안 진단 사용 방법

1. `start.bat` 실행 후 브라우저에서 http://127.0.0.1:5000 접속
2. 왼쪽 메뉴의 서버 등록 화면(`/servers`)에서 "새 서버 등록" 입력
   - 이름, 호스트(IP), SSH 포트(기본 22), SSH 사용자명, SSH 개인키 경로, 역할(예: A-기본설치), 설명
   - 개인키는 **파일 경로만** DB에 저장되고 키 내용은 저장되지 않습니다.
3. 등록된 서버 행에서 **"호스트 키 등록"** 클릭 — 최초 1회 대상 서버의 호스트 키 지문을 등록(TOFU)
4. **"서버 진단 실행(25개)"** 클릭 — 진단 상세 화면에서 점수, 커버리지, 항목별 판정·현재값·기대값, FAIL 항목의 조치 방법 확인
5. **"웹 보안 진단 실행(8개)"** 클릭 — 등록된 호스트의 80/443 포트를 대상으로 웹 항목 점검(서버 점수와 합산하지 않음)
6. 그 밖의 기능
   - 조치 전후 비교: `/compare`에서 진단 2개를 골라 항목별 개선/퇴보/변화없음 확인
   - 설정 변경 점검: **"기준선 승인·저장"**으로 기준선을 저장한 뒤 **"설정 변경 점검"**으로 현재 상태와 비교
     (대상 서버에 `vm_lab/cis-baseline-hash` 헬퍼와 `vm_lab/99-cis-baseline-hash.sudoers` 규칙 설치 필요 — 파일 안의 적용 방법 참고)
   - 다중 서버: **"전체 서버 순차 진단 실행"** — 등록된 서버를 한 대씩 순서대로 진단
   - 진단 이력: `/history`, 인쇄용 보고서: 진단 상세 화면 → "보고서 보기"

> 진단 대상은 본인이 관리하거나 점검 허락을 받은 서버·웹사이트로 한정하세요.

## 다른 PC로 옮겨서 실행하는 방법

1. 이 폴더 전체를 복사하거나 git으로 clone
2. `venv/`는 포함하지 않아도 됩니다 — `start.bat`이 새로 만듭니다
3. `vm_lab/ssh/`의 개인키(`capstone_vm_key`)는 **배포에 포함되지 않습니다**(`.gitignore` 처리).
   본인의 진단 대상 서버에 맞는 SSH 키를 별도로 준비해 `vm_lab/ssh/` 또는 원하는 경로에 두고,
   서버 등록 화면에서 그 경로를 입력하세요.
4. `db/capstone.sqlite3`가 없으면 최초 실행 시 자동 생성됩니다(빈 DB로 시작).

## 프로젝트 구조

```
app/              Flask 앱 (라우트, 템플릿, 정적 CSS)
engine/            진단 엔진 (체크 로직, 실행기, 점수 계산)
  checks/          서버 25개 + 웹 8개 진단 함수
  executor.py      LocalLinuxExecutor / WslExecutor / SSHExecutor
  scoring.py       점수·커버리지 계산
  baseline.py      설정 변경 감시(SHA-256 스냅샷 비교)
  multi_server.py  다중 서버 순차 진단
  comparison.py    조치 전후 비교
data/definitions/  서버 25개·웹 8개 항목 정의(JSON, CIS 매핑 포함)
db/                SQLite 스키마·접근 함수
tests/             pytest 단위 테스트(전부 가상 데이터)
scripts/           CIS 매핑표 생성, 성능 측정 스크립트
vm_lab/            실제 VM 구축·보안조치 스크립트(참고용)
artifacts/         실측 스크린샷·성능 데이터·전후 비교 리포트
docs/              데이터 모델, 기술 노트, CIS 매핑표
```

## 주요 기능

| 기능 | 위치 |
|---|---|
| 서버 보안 진단 25개 항목 | `/servers` → "서버 진단 실행" |
| 웹 보안 진단 8개 항목 | `/servers` → "웹 보안 진단 실행" |
| 전체 대시보드(KPI, 게이지, 도넛, 추이 그래프) | `/` |
| 진단 이력 | `/history` |
| 조치 전후 비교 | `/compare` |
| 설정 변경 감시(기준선 캡처·비교) | `/servers` → "기준선 승인·저장" / "설정 변경 점검" |
| 다중 서버 순차 진단 | `/servers` → "전체 서버 순차 진단 실행" |
| 인쇄/PDF용 보고서 | 진단 상세 화면 → "보고서 보기" |

## 실측 결과 요약

실제 Ubuntu 20.04.6 LTS VM을 대상으로 한 실측 결과, 성능 측정, Lynis 비교, 조치 전후(B→C) 비교 등은
`PROJECT_STATUS.md`와 `artifacts/` 폴더에 정리되어 있습니다. 모든 수치는 실측치이며 임의로 생성한 값이 아닙니다.

## 프로젝트의 한계점

- 점수는 CIS 공식 인증 점수나 실제 침해 확률이 아니며, 본 프로젝트가 정의한 가중 준수 지표입니다.
- 서버 진단은 CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 중 선정한 25개 항목만 다루며, 전체 Benchmark를 점검하지 않습니다.
- `sshd -T` 등 root 권한이 필요한 항목은 대상 서버에 최소 권한 sudo가 없으면 REVIEW(PERMISSION_DENIED)로 남습니다.
- 다중 서버 진단은 병렬이 아닌 순차 실행이며, 실측은 원본 VM과 링크드 클론 2대에서만 수행했습니다.
  완전히 별도의 하드웨어·네트워크에 있는 서버 간 비교는 수행하지 않았습니다.
- 웹 진단의 조치 방법 문구(`data/definitions/web_items.json`)는 8개 중 6개가 nginx 설정 예시로 작성되어 있어, Apache 등 다른 웹 서버에는 그대로 적용되지 않습니다.
- WEB-02(구버전 TLS) 판정은 진단 PC의 OpenSSL이 TLS 1.0/1.1 클라이언트를 지원하는지에 영향을 받습니다(미지원 시 REVIEW).
- Lynis와의 비교는 두 도구를 동일 권한으로 다시 실행한 교차 비교가 아니라, 각 도구의 기본 실행 방식 그대로 비교한 것입니다.
- `scripts/measure_performance.py`는 콜드/웜 스타트를 구조화된 필드로 구분하지 않습니다.
- `tests/test_baseline_hash_helper_security.py`는 Windows + WSL 실행을 전제로 작성되어, 순수 Linux 환경에서는 10개 테스트가 실패합니다
  (2026-12-18 Linux·Python 3.13 환경에서 확인: 96 passed, 10 failed).
- 대시보드는 `127.0.0.1`에만 바인딩되며 로그인·사용자 인증 기능이 없습니다. 외부 공개 배포를 전제로 만들지 않았습니다.
