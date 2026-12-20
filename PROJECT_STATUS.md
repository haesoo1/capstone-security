# 프로젝트 진행 상태

마지막 업데이트: 2026-12-14 (실증 우선순위 1~7 완료 — nginx 웹진단, A/B/C 스냅샷, 조치 전후 비교, 수동점검 비교, 설정변경감시, 다중서버 2대 실측, Lynis 비교)

## 완료한 단계
- STEP 0: 환경 및 자료 확인
- STEP 1: 프로젝트 초기화 및 진단 기준 정의
- STEP 2: 핵심 서버 진단 엔진 개발
- STEP 4: Flask 대시보드 + SQLite (완료, 아래 "구현된 기능" 참고)
- STEP 5: 웹 보안 진단 8개 항목 구현 + 단위 테스트 (완료, **실제 nginx 대상 검증은 VM에 nginx 설치 후 별도 진행 예정**)
- STEP 6 (일부): VM 없이 개발 가능한 부분 선행 구현 완료 — ①설정 변경 감시(SHA-256 기준선·비교), ②SSH 다중 서버 순차 진단, ③조치 전후 비교 기능, ④성능 평가 자동화 스크립트.
- **STEP 3 (핵심 완료)**: Ubuntu Server 20.04.6 LTS VM(`capstone-ubuntu2004`, IP `192.168.56.102`) 구축 완료, SSH 키 인증 연결 성공, **서버 진단 25개 항목을 실제 VM에서 3회 실측**, world-writable/unowned-files 점검을 실제 ext4에서 재검증(WSL 오탐 재현 안 됨 확인), 읽기전용 안전성(진단 전후 49개 설정파일 해시·메타데이터 비교) 검증 완료.

## STEP 3 실제 VM 진단 결과 (실측, 2026-12-14)
- 대상: Ubuntu 20.04.6 LTS, `capstone-vm` (192.168.56.102), SSH 키 인증(`vm_lab/ssh/capstone_vm_key`)
- **3회 반복 측정 결과 — 전부 동일한 판정**: 점수 40.4점, 커버리지 80.0%, 안전 9 / 취약 11 / 확인필요 5 (PASS 9 / FAIL 11 / REVIEW 5)
- 소요시간(duration_ms): 첫 실행 13,031ms(콜드 스타트), 이후 2회 3,188ms·3,483ms(SSH 연결 재사용 없이 매번 새로 접속했음에도 안정적)
- **REVIEW 5건은 전부 예상된 권한 부족**: SRV-SSH-01~04는 `sshd -T` 실행에 sudo가 필요해 PERMISSION_DENIED로 정확히 처리됨(labadmin 계정이 NOPASSWD sudo가 아니므로 당연한 결과이며, 거짓 PASS가 아님을 확인). SRV-LOG-04는 CIS 원문 자체가 Manual 판정이라 의도된 REVIEW.
- **world-writable(SRV-FILE-04)/unowned-files(SRV-FILE-03) 재검증**: 둘 다 PASS, **WSL에서 나타났던 `/mnt/c`·`/mnt/d` drvfs 오탐이 실제 ext4 파일시스템에서는 재현되지 않음을 확인** — 이전에 "WSL 고유 현상으로 추정"했던 가설이 실측으로 확정됨.
- **읽기전용 안전성 검증**: 진단 실행 전후 49개 설정 파일의 SHA-256/권한/소유자/그룹을 비교한 결과 **설정 파일은 전부 무변경**, 변경된 2건(`/var/log/syslog`, `/var/log/auth.log`)은 SSH 접속 자체가 OS 로그에 기록되는 정상 동작이며 진단 엔진에 의한 변경이 아님을 확인(`artifacts/before_after/real_vm_readonly_safety_verification.md` 참고).
- Flask DB에 server_id=1(`capstone-vm (실습 VM)`)로 등록, scan_id 1~3으로 저장(`is_real_target=1`).
- 성능 측정: `scripts/measure_performance.py` 실행 결과 평균 3,416ms(중앙값 3,483ms, 최소 3,188ms, 최대 3,577ms) — `artifacts/performance/real_vm_performance_*` 3종.

## 실증 우선순위 1~7 완료 결과 (실측, 2026-12-14)

1. **nginx 설치 + 웹 보안 8개 실제 검증**: HTTP-only 기본 설치 상태에서 7 REVIEW + 1 FAIL 확인 → 자체서명 TLS + 보안 헤더(`vm_lab/nginx_https_setup.sh`) 적용 후 6 PASS + 1 FAIL(자체서명 인증서 신뢰체인 실패, 의도된 정상 판정) + 1 REVIEW(쿠키 미사용, NOT_APPLICABLE) 재확인.
2. **VM 스냅샷 + A/B/C 실험 환경**: 취약 상태(B) 스냅샷, CIS 조치 적용 후(C) 스냅샷 확보. C 스냅샷에서 링크드 클론(`capstone-ubuntu2004-clone2`, IP 192.168.56.103) 생성해 다중 서버 실험 환경 구성.
3. **조치 전후 점수 비교(B→C)**: scan_id=4(B) → scan_id=8(C), 점수 38.6→90.2(+51.6점), 커버리지 96.0%→88.0%(ufw 권한버그 수정으로 1건이 오탐 FAIL→정확한 REVIEW로 재분류된 결과), 12개 항목 FAIL→PASS/REVIEW 개선, 퇴보 0건. (`artifacts/before_after/real_vm_scenario_B_to_C_comparison.md`)
4. **수동 점검 대비 정확도·소요시간**: 독립적으로 작성한 수동 SSH 점검 스크립트(엔진 코드 재사용 없음)로 6개 항목, 이후 25개 항목 전체를 각각 재확인한 결과 **엔진의 `current_value`와 100% 일치**. 소요시간은 수동 1.77~2.27초 vs 엔진 웜실행 3.2~3.6초(엔진이 구조화된 파싱·검증 때문에 다소 느림, 과장 없이 그대로 기록). (`artifacts/performance/real_vm_manual_check_raw_values.json`)
5. **설정 변경 감시 실제 검증**: Flask 라우트(`/capture_baseline`, `/check_baseline`, `/baseline_changes`) 경유로 실제 VM 대상 캡처→비교 수행, 49개 파일 중 로그 2건(SSH 세션 자체 기록)만 변경 확인, 설정 파일 변경 0건.
6. **SSH 다중 서버 순차 진단 실측 (2대)**: 원본(.102)과 링크드 클론(.103)을 각각 독립 서버로 등록 후 `scan_servers_sequentially()` 실행 → scan_id=9(server_id=1), scan_id=10(server_id=2) 각각 정상 저장, 두 서버 모두 점수 90.2/커버리지 88.0%로 동일(클론이 조치완료 스냅샷 기반이므로 예상된 결과). 클론 생성 시 발생한 MAC 주소 변경→netplan 불일치, IP 중복(.102 secondary 잔류) 문제는 `ip addr del`로 해결(활성 SSH 세션의 주소는 건드리지 않아 연결 유지), SSH 호스트 키 중복(동일 fingerprint)은 디스크 클론의 정상적 특성임을 확인 후 TOFU로 등록.
7. **Lynis 비교 실험**: Lynis 2.6.2 `audit system --quick` 실행, Hardening index 61/100, Warning 3건·Suggestion 50건 실측. 엔진과 겹치는 항목(telnet 잔여 패키지, auditd 빈 룰셋)은 동일 결론 도달, SRV-NET-01의 REVIEW는 엔진이 비root로 실행된 설계상 결과(Lynis는 root 실행)임을 확인. (`artifacts/before_after/lynis_vs_engine_comparison.md`, `artifacts/lynis_raw_report.txt`)

## 남은 작업 (우선순위 8~9)
- 실제 대시보드 브라우저 렌더링 확인(현재는 `app.test_client()` 스모크 테스트만 완료, 실브라우저 구동·스크린샷 미실시)
- 발표자료용 Flask 대시보드 실행화면 자동 캡처(VM 콘솔 스크린샷은 확보됨, 대시보드 화면은 아직)

## 구현된 기능
- 프로젝트 폴더 구조(`app/`, `engine/`, `data/`, `db/`, `tests/`, `reports/`, `scripts/`, `vm_lab/`, `artifacts/`)
- Python venv 생성 및 `requirements.txt` 설치(Flask, paramiko, requests, pytest, cryptography)
- 서버 진단 25개 항목 정의: `data/definitions/server_items.json` (CIS 20.04 Benchmark 원문의 Profile/Audit/Default Value를 실제로 확인해서 작성, 고유 CIS 번호 40개 참조)
- 웹 진단 8개 항목 정의: `data/definitions/web_items.json` (OWASP Secure Headers / Mozilla TLS 기준)
- 공통 데이터 모델·판정 구조 설계 문서: `docs/DATA_MODEL.md`
- CIS 매핑표 자동 생성 스크립트: `scripts/gen_cis_mapping.py` → `docs/CIS_MAPPING.md`
- **로컬 진단 엔진** (`engine/`):
  - `engine/models.py` — Verdict/ReviewReason, ItemResult/SubCheckResult, 묶음 항목 판정 규칙(`combine_sub_results`)
  - `engine/executor.py` — `CommandExecutor` 추상 인터페이스 + `LocalLinuxExecutor`(실제 Linux 직접 실행) + `WslExecutor`(개발용 보조)
  - `engine/parse_utils.py` — stat/dpkg/systemctl/`sshd -T`/sysctl 공통 파싱 헬퍼
  - `engine/checks/{account,file_perm,ssh,service,logging_audit,network}.py` — 25개 항목 전체의 진단 로직 구현
  - `engine/registry.py` — check_id 허용 목록(임의 코드 실행 금지)
  - `engine/diagnose.py` — 항목 로드 + 실행 + 예외 격리(`run_item`/`run_all`)
  - `engine/scoring.py` — 점수/커버리지 계산 (가중치 하드코딩 없음, N/A 처리 포함)
  - `engine/executor.py`의 `SSHExecutor` — Paramiko 기반 원격 실행기(STEP 6용으로 앞서 구현). TOFU 방식 호스트 키 등록(`register_new_host`, SHA256 fingerprint 반환), 이후 접속은 `RejectPolicy`로 미등록/변경된 키 거부.
- **웹 보안 진단 엔진** (`engine/checks/web.py`, STEP 5):
  - 8개 항목: HTTP→HTTPS 리다이렉트, 구버전 TLS(1.0/1.1) 비활성, 인증서 유효기간/신뢰체인, HSTS, X-Content-Type-Options, 클릭재킹 방어(X-Frame-Options/CSP), 쿠키 Secure·HttpOnly, Server 헤더 버전 노출.
  - `engine/web_registry.py`(허용 목록) + `engine/web_diagnose.py`(`run_all_web`) — 서버 진단과 동일한 `ItemResult`/`combine_sub_results` 구조를 그대로 재사용.
- **Flask 대시보드 + SQLite** (STEP 4):
  - `db/schema.sql`, `db/database.py` — servers/scans/scan_results/baseline_files/baseline_changes 테이블. `is_real_target` 플래그로 실제 VM 데이터와 가상 데이터 구분. SSH 키는 경로만 저장(내용 저장 안 함).
  - `app/` — Flask 앱 팩토리, Blueprint 라우트(대시보드/서버 등록·진단/서버 진단 실행/웹 진단 실행/진단 상세·필터/이력/인쇄용 리포트), 다크 테마 템플릿, 모든 페이지에 "공식 CIS 인증 점수 아님" 고정 안내문.
  - `run.py` — `127.0.0.1`에만 바인딩, `debug=False`.
- **설정 변경 감시** (STEP 6 선행, `engine/baseline.py`):
  - `server_items.json`의 `related_files`에서 감시 대상 파일 목록을 하드코딩 없이 추출. glob 패턴(`*.conf`, 디렉터리)은 `find`로 실제 파일 목록을 먼저 조회.
  - 파일별 SHA-256(`sha256sum`) + 권한/소유자/그룹 스냅샷 → `compare_snapshots()`로 hash/permission/owner/group/created/deleted 변경 분류.
  - `db.database.save_baseline/get_latest_baseline/save_baseline_changes/list_baseline_changes` + Flask 라우트 `/servers/<id>/capture_baseline`(관리자 승인 시에만 기준선 갱신), `/servers/<id>/check_baseline`(읽기 전용 비교), `/servers/<id>/baseline_changes`(이력 화면).
  - `affected_item_ids()`로 변경된 파일과 연관된 진단 항목만 추려 전체 재검사 방지.
- **SSH 다중 서버 관리** (STEP 6 선행, `engine/multi_server.py`):
  - `scan_servers_sequentially()` — 등록된 서버를 하나씩(동시 실행 아님) 순차 접속·진단. 한 서버 실패가 다음 서버 처리를 막지 않음.
  - Flask 라우트 `/servers/scan_all` + "전체 서버 순차 진단 실행" 버튼, 결과 화면(`multi_scan_result.html`).
- **조치 전후 비교** (STEP 6 선행, `engine/comparison.py`):
  - 두 scan_id의 결과를 item_id 기준으로 맞춰 FAIL<REVIEW<PASS 등급으로 개선/퇴보/변화없음 분류.
  - Flask 라우트 `/compare`(진단 2개 선택 → 비교 결과 테이블), 네비게이션에 "조치 전후 비교" 링크 추가.
- **성능 평가 자동화 스크립트** (STEP 6 선행, `scripts/measure_performance.py`):
  - DB의 `scans.duration_ms`를 `is_real_target`별로 분리 집계해 CSV/JSON/Markdown을 `artifacts/performance/`에 저장.
  - **숫자를 새로 만들지 않음** — 실행된 스캔이 없으면 "측정된 스캔 없음"을 그대로 출력(실측치 없이 임의 수치 생성 금지 원칙 반영). 현재 DB가 비어 있어 생성된 리포트는 즉시 삭제함(의미 없는 0건 placeholder이므로 보관하지 않음, STEP 3 VM 완료 후 실제 스캔 실행 시 재생성 예정).

## 실제 테스트된 기능
- `tests/test_item_definitions.py` 7개 + `tests/test_engine_checks.py` 21개 + `tests/test_diagnose_e2e.py` 6개 = **총 34개 pytest 전부 통과**(가상 MockExecutor 사용):
  - 25개 항목 전부 PASS/FAIL/REVIEW 대표 경로 검증, 권한 부족 시 거짓 PASS가 나오지 않는지 별도 검증(`test_root_required_items_degrade_to_review_without_privilege`)
  - registry 배선 검증(JSON의 25개 check_id가 전부 등록되어 있는지)
  - 점수 계산 공식 검증(전부 PASS→100점, 혼합 사례, 전부 REVIEW→N/A)
- **실제 Linux 환경 스모크 테스트**: WSL2 Ubuntu(26.04, CIS 20.04 대상 버전과 다름 — 어디까지나 엔진 배선이 실제 서버에서 크래시 없이 동작하는지 확인하는 목적)에서 25개 항목 전체를 `WslExecutor`로 실행 → 예외 없이 완료, FAIL 10 / PASS 9 / REVIEW 6, 점수 44.4점 산출. sudo 없이 실행해 SSH 5개 항목이 의도대로 REVIEW(PERMISSION_DENIED)로 안전하게 처리되는 것도 실측 확인. **이 결과는 CIS 20.04 판정 검증이 아니라 엔진 동작 검증이며, 진짜 판정 검증은 STEP 3의 Ubuntu 20.04.6 VM에서 수행한다.**
- `tests/test_database.py` 2개, `tests/test_flask_app.py` 4개(연결 불가 호스트에서도 500 없이 안전하게 처리되는지 포함) 전부 통과.
- `tests/test_web_checks.py` 21개 — 로컬 전용 가상 HTTP(S) 테스트 서버(`tests/web_test_server.py`, 자체 서명 인증서 자동 생성)로 웹 8개 항목의 PASS/FAIL/REVIEW 대표 경로 전부 검증(가상 데이터). **실제 nginx 대상 검증은 아직 미실시**(STEP 3 VM 완료 후).
- `tests/test_baseline.py` 14개 — 설정 변경 감시 로직(스냅샷 비교, glob 확장, 영향 항목 매핑) 전부 MockExecutor로 검증.
- `tests/test_comparison.py` 6개 — 조치 전후 비교 로직(개선/퇴보/변화없음 분류) 전부 통과.
- `tests/test_multi_server.py` 2개 — 127.0.0.1의 닫힌 포트로 "연결 실패해도 다음 서버로 진행"하는지 검증.
- `tests/test_measure_performance.py` 5개 — 성능 집계 로직(평균/중앙값/최소/최대, scan_type별 분리, null 제외) 검증.
- **테스트 전체 합계: pytest 90개 통과** (서버 진단 34개 + DB 2개 + Flask 6개 + 웹 진단 21개 + 설정변경감시 14개 + 비교 6개 + 다중서버 2개 + 성능집계 5개).

## 미검증 기능
- Flask 대시보드에 Chart.js 기반 점수 추이 그래프 미구현(`app/static/js/` 폴더만 존재, 실제 차트 코드 없음)
- 실브라우저에서 대시보드를 직접 구동해 본 적 없음(`app.test_client()` 스모크 테스트로만 200 응답 확인)
- 발표자료용 대시보드 실행화면 캡처 미실시(VM 콘솔 스크린샷만 확보됨)
- `scripts/measure_performance.py`가 콜드스타트/웜실행을 구조화된 필드로 구분하지 않음(현재는 문서상 기록으로만 구분)

## 남은 작업
- 실브라우저로 대시보드 구동 후 화면 확인 + 발표자료용 스크린샷 캡처
- STEP 8: 최종 제출물(README, 설치 가이드, 최종 보고서, 아키텍처 다이어그램, DB 스키마 문서, CIS 매핑표, 성능 결과, 발표자료, 데모 시나리오)
- STEP 8: 최종 제출물
- Flask 대시보드 Chart.js 점수 추이 그래프 추가 (후순위, 기능 자체는 선택사항이었으나 마스터 프롬프트 요구사항이므로 STEP 6~7 사이 여유 시 진행)

## 발생한 문제와 해결 방법
- (STEP 0~1에서 이어짐) CIS 매핑 과정에서 자체 항목 2개(SRV-SVC-03 GUI 패키지, SRV-LOG-03 auditd)가 참조하는 CIS 권고 4개가 Level 1이 아니라 **Level 2 - Server** 프로파일임을 실제 PDF에서 확인 → `extended_scope: true`로 표시.
- 가중치 합계: 서버 58점, 웹 18점 — JSON에서 자동 합산.
- 기존 VM `Ubuntu-os`는 부팅 시 "No bootable medium found" 발생, 내부 OS 버전 확인 불가 → 사용자 지시에 따라 **기존 VM 보존, 새 Ubuntu Server 20.04.6 LTS 실습 VM을 STEP 3에서 신규 구축**하기로 결정.
- WSL 스모크 테스트 중 SRV-FILE-04(world-writable) 점검이 `/mnt/c`, `/mnt/d` 등 WSL의 Windows 드라이브 마운트(drvfs)를 world-writable로 오탐 — **STEP 3에서 실제 Ubuntu 20.04.6 VM(ext4)으로 재검증한 결과 오탐이 재현되지 않음을 확인(해결)**. WSL 고유의 drvfs 에뮬레이션 특성이었음이 실측으로 확정됨.
- **VM 설치 완료 후 "Reboot Now" 단계에서 Subiquity 설치 오류 발생**: curtin의 설치 후 정리 단계(`/target` 언마운트 시퀀스)에서 `cmd-in-target: FAIL`로 실패해 "Rebooting..." 메뉴가 멈춤. 로그 확인 결과 커널·GRUB·OpenSSH 설치와 보안 업데이트 자체는 "All upgrades installed"로 이미 정상 완료된 뒤였음 → 재설치 대신 **VM을 강제 종료(poweroff) 후 boot1을 disk로 변경해 재시작**, 정상적으로 "Ubuntu 20.04.6 LTS capstone-vm login:" 프롬프트까지 부팅 확인(재설치 불필요, 데이터 손실 없음).
- **SSH 공개키 등록 과정에서 BOM/CRLF 오염**: 사용자가 PowerShell의 `type` 명령으로 공개키를 파이프해 `authorized_keys`에 추가했는데, `type`이 UTF-8 BOM(3바이트)과 CRLF 줄바꿈(CR 1바이트)을 추가해 107바이트(원본 103바이트)가 되었고 OpenSSH가 이를 무효한 키로 간주해 인증 거부. `cat -A`로 `^M$`를 확인해 원인 특정 → `sed`로 BOM/CR 제거 후 정상 인증 성공.
- **BOM/CR 제거 명령 실행 중 커널 패닉 발생**: 사용자가 `ssh -t` 명령 실행 중 응답이 없어 Ctrl+C로 중단했는데, 직후 VM이 실제 커널 패닉("Kernel panic - not syncing: Machine halted")으로 멈춤(화면 캡처로 확인, `artifacts/screenshots/real_vm_install_error_incident_2026-12-14.png` 계열). Ctrl+C 자체가 원인인지는 불명확하나(SSH 세션 강제 종료가 게스트 커널에 직접 영향을 주는 경로는 일반적이지 않음), VM을 강제 종료 후 재시작하여 정상 복구(디스크 데이터 손상 없음, 재설치 불필요) — 재부팅 후 설정 변경 여부도 읽기전용 안전성 검증에서 함께 확인됨.
- STEP 3 VM 자동 무인설치(autoinstall) 2회 실패: ①BIOS 펌웨어에서 autoinstall 커널 파라미터가 적용된 isolinux.cfg를 패치했음에도 실제로는 GRUB 경로로 부팅되어 일반 설치 메뉴로 진입(원인: Ubuntu 20.04.6 live-server ISO가 BIOS에서도 GRUB으로 부팅하는 것으로 추정), ②펌웨어를 EFI로 변경 후 재시도했으나 EFI 부팅 자체가 멈춤(화면 출력 없이 3분 이상 정지, VBox.log상 PciHostBridgeDxe.efi 로딩 직후 행). 사용자 지시에 따라 자동화 반복을 중단하고 **수동 GUI 설치로 전환**(기존 VM·호스트 파일 보존, ISO를 일반 DVD로 재장착, BIOS 펌웨어로 복귀). 사용자가 12단계 안내에 따라 현재 직접 설치 진행 중.
- Flask 테스트(`test_scan_with_unreachable_host_does_not_crash`) 작성 시 "연결 불가 호스트" 시나리오로 `10.255.255.1`(라우팅은 되나 응답 없는 주소)을 쓰면 TCP 연결 시도가 비정상적으로 오래 걸려 테스트가 멎는 것처럼 보임 → `127.0.0.1:1`(닫힌 로컬 포트, 즉시 connection-refused)로 교체 후 해결. Windows에서 닫힌 포트로의 TCP 연결 거부 자체도 ~2초 정도 걸리는 것은 정상(소켓 레벨 지연이지 코드 버그 아님) — 61개 전체 테스트 73~87초대는 이 지연이 누적된 것으로, 추가 최적화는 투자 대비 실익이 낮다고 판단해 보류.

## 주요 파일 위치
- `data/definitions/{server_items,web_items}.json` — 항목 정의
- `engine/` — 진단 엔진 전체 (models/executor/parse_utils/checks/registry/diagnose/scoring, web_registry/web_diagnose, checks/web.py, baseline.py, multi_server.py, comparison.py)
- `db/` — `schema.sql`, `database.py` (SQLite 계층, baseline 관련 함수 포함)
- `app/` — Flask 앱(`__init__.py`, `routes.py`, `templates/` — baseline_changes.html/multi_scan_result.html/compare_select.html/compare_result.html 포함, `static/`)
- `scripts/measure_performance.py` — 성능 평가 자동화(DB 실측치 집계, artifacts/performance/에 CSV·JSON·MD 저장)
- `run.py` — 실행 진입점(localhost:5000, debug=False)
- `vm_lab/ssh/` — SSH 키페어(`capstone_vm_key`/`.pub`), `known_hosts`(TOFU 등록 결과)
- `docs/DATA_MODEL.md`, `docs/CIS_MAPPING.md`, `docs/PROJECT_PLAN_REVISED.md`, `docs/TECH_NOTES.md`
- `tests/` — pytest 90개(`mock_executor.py`, `web_test_server.py`는 가상 데이터 전용 보조 모듈)
- `docs/cis_reference/` — CIS PDF 추출 자료 (TOC 수준, Audit 원문 포함 파일은 `.gitignore` 처리)
- `artifacts/` — 발표자료용 실측 자료 보관 폴더(`README.md`에 real_vm_/mock_ 구분 규칙)

## 프로젝트 실행 명령어
```powershell
cd C:\Users\User\Desktop\capstone-security
venv\Scripts\python.exe -m pytest tests/ -v
venv\Scripts\python.exe scripts/gen_cis_mapping.py
venv\Scripts\python.exe scripts/measure_performance.py
venv\Scripts\python.exe run.py   # http://127.0.0.1:5000
```

## 현재까지의 검증 결과
- JSON 항목 정의 구조·가중치·분류 일치성: 테스트 7개 통과.
- 진단 엔진 로직(가상 데이터, 서버 25개): 테스트 27개 통과.
- 진단 엔진 배선(실제 Linux 실행): WSL에서 25개 항목 크래시 없이 실행 확인(판정 자체는 참고용, OS 버전 불일치).
- DB 계층: 테스트 2개 통과.
- Flask 라우트(연결 불가 호스트 포함 + 실제 스캔 데이터 존재 시 history 렌더링): 테스트 6개 통과.
- 웹 보안 진단 8개 항목(가상 로컬 서버): 테스트 21개 통과.
- 설정 변경 감시 로직: 테스트 14개 통과.
- 조치 전후 비교 로직: 테스트 6개 통과.
- 다중 서버 순차 진단(연결 실패 처리): 테스트 2개 통과.
- 성능 평가 집계 로직: 테스트 5개 통과.
- **pytest 합계 90개 전부 통과.**
- **실제 CIS 20.04.6 대상 서버 진단: 완료.** `192.168.56.102`(capstone-vm)에서 25개 항목 3회 실측, 점수 40.4점/커버리지 80.0%로 재현성 확인. world-writable WSL 오탐 재현 안 됨 확인. 읽기전용 안전성 검증 완료(설정 파일 무변경, 로그 파일만 정상 변경).
- **웹 8개 항목 실제 nginx 검증: 완료.** HTTP-only 상태(7 REVIEW+1 FAIL) → 자체서명 HTTPS 적용 후(6 PASS+1 FAIL+1 REVIEW, 모두 의도된 정상 판정).
- **다중 서버 순차 진단 2대 실측: 완료.** 원본(.102)+링크드 클론(.103), scan_id=9/10 각각 독립 저장.
- **Lynis 비교: 완료.** Hardening index 61/100, 엔진과 겹치는 항목은 동일 결론.
- **B→C 조치 전후 비교: 완료.** 38.6점→90.2점(+51.6), 12개 항목 개선, 퇴보 0건.

## 다음 단계에서 시작할 작업
- 실브라우저로 대시보드 구동 + 발표자료용 실행화면 캡처(우선순위 8~9)
- STEP 8 최종 제출물 준비(README, 설치 가이드, 최종 보고서, 아키텍처 다이어그램, CIS 매핑표, 발표자료, 데모 시나리오)

## 최종 발표자료 준비 요구사항 (개발 중 계속 누적, 발표자료 자체는 최종 단계에서 제작)

개발/테스트 과정에서 아래 9종 자료를 실제로 확보되는 즉시 폴더에 저장한다. **실제로 측정·실행하지 않은 수치나 화면은 절대 생성하지 않는다.**

1. **실행 화면 스크린샷** → `artifacts/screenshots/` (Flask 대시보드 등 구현되는 대로 Playwright 등으로 자동 캡처, 파일명에 기능명·날짜 포함)
2. **시스템 아키텍처 및 진단 처리 흐름도** → `artifacts/architecture/` (Mermaid 소스 + 렌더링 이미지)
3. **실제 성능 평가 결과** → `artifacts/performance/` (CSV/JSON/Markdown, STEP 7에서 실측)
4. **조치 전후 비교 결과** → `artifacts/before_after/` (B→C 시나리오 실측, STEP 7)
5. **실제 VM 테스트 결과 vs 단위 테스트 가상 데이터 구분** → 파일/디렉터리명에 `real_vm_` 또는 `mock_` 접두사로 항상 구분, `artifacts/README.md`에 구분 기준 명시
6. **기능별 사용 기술·작동 원리·핵심 알고리즘 설명** → `docs/TECH_NOTES.md`에 기능 구현 시점마다 추가
7. **목표 대비 달성 수준 및 한계점** → `PROJECT_STATUS.md`의 "미검증 기능"/"남은 작업"을 최종 단계까지 계속 갱신 후 발표 시 그대로 인용
8. **1분 이내 시연 시나리오** → STEP 8(최종 단계)에서 작성
9. **시연 영상 녹화 절차** → STEP 8(최종 단계)에서 작성

각 STEP을 마칠 때, 해당 STEP에서 실제로 생성된 자료가 있으면 이 섹션 아래 "확보된 자료 목록"에 체크한다.

### 확보된 자료 목록
- [x] 1. 스크린샷 (`artifacts/screenshots/real_vm_login_prompt_capstone-vm_2026-12-14.png` 등 3종 — 실제 VM 로그인/설치오류/복구 화면)
- [ ] 2. 아키텍처/흐름도
- [x] 3. 성능평가 결과 (`artifacts/performance/real_vm_performance_*` — 실제 VM 3회 측정, 평균 3,416ms)
- [ ] 4. 조치 전후 비교 (B/C 시나리오 실측은 아직 — 단, 읽기전용 안전성 검증용 전후 비교는 완료: `artifacts/before_after/real_vm_baseline_before/after_scan.json`, `real_vm_readonly_safety_verification.md`)
- [x] 5. 실제 VM vs 가상 데이터 구분 규칙 문서화 (`artifacts/README.md`)
- [x] 6. 기술 노트 (`docs/TECH_NOTES.md`, STEP 1~2·4·5·6 항목 작성됨, 이후 계속 추가)
- [ ] 7. 목표 대비 달성도
- [ ] 8. 시연 시나리오 (최종 단계 전까지 보류)
- [ ] 9. 녹화 절차 (최종 단계 전까지 보류)
