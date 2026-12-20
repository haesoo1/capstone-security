# 발표자료용 화면 캡처 목록 (UI 최종 확정 후 재정리)

Flask 앱은 `start.bat` 또는 `venv\Scripts\python.exe run.py`로 실행 중이어야 하며,
접속 주소는 모두 `http://127.0.0.1:5000` 기준입니다. 저장 경로는 프로젝트 루트 기준
상대 경로이며, 폴더가 없으면 미리 만들어 두세요.

캡처 방법: 기존 Edge 창(또는 원하는 브라우저)에서 그대로 주소 입력 후 이동 →
Win+Shift+S(캡처 도구)로 창/영역 캡처 → 아래 파일명으로 저장.
**기존에 열려 있는 브라우저 프로세스는 건드리지 않습니다. 자동 헤드리스 캡처는 다시 시도하지 않습니다.**

---

## 1. 기존 요청 화면 (04~10번, 신규 캡처) — 확보 완료

| 번호 | 화면 이름 | 접속 URL | 저장 파일명 | 저장 경로 |
|----|----------|----------|------------|----------|
| 04 | 전체 대시보드 | `/` | `04_dashboard_main_1.png` ~ `_3.png` (스크롤 연속 캡처 3장) | `artifacts/screenshots/dashboard/` |
| 05 | 진단 이력 | `/history` | `05_history.png` | `artifacts/screenshots/dashboard/` |
| 06 | 조치 전후 비교 선택 화면 | `/compare` | `06_compare_select.png` | `artifacts/screenshots/dashboard/` |
| 07 | 조치 전후 비교 결과 (공식 B→C 시나리오, scan 4→8) | `/compare?before=4&after=8` | `07_compare_result_B_to_C_1.png` ~ `_2.png` (스크롤 연속 캡처 2장) | `artifacts/screenshots/dashboard/` |
| 08 | 서버 진단 상세 (최신, 서버 진단, scan 9) | `/scans/9` | `08_scan_detail_server_1.png` ~ `_5.png` (스크롤 연속 캡처 5장) | `artifacts/screenshots/dashboard/` |
| 09 | 웹 보안 진단 상세 (scan 6) | `/scans/6` | `09_scan_detail_web_1.png` ~ `_2.png` (스크롤 연속 캡처 2장) | `artifacts/screenshots/dashboard/` |
| 10 | 설정 변경 감시 이력 (서버 1번) | `/servers/1/baseline_changes` | `10_baseline_changes.png` | `artifacts/screenshots/dashboard/` |

비고: 07번은 보고서(`docs/FINAL_RESULTS.md`)에 기록된 공식 조치 전후 비교(38.6점→90.2점)와
일치하는 scan_id(4→8)로 지정했습니다. 다른 조합을 쓰고 싶다면 `/history`에서 원하는
scan_id 2개를 확인한 뒤 URL의 before/after 값만 바꾸면 됩니다.

**연속 캡처 파일 규칙**: 04, 07, 08, 09번처럼 한 화면이 길어서 한 장에 다 들어가지 않는 경우,
스크롤을 내려가며 여러 장으로 나눠 캡처했습니다. `_1`이 페이지 상단, 이후 번호(`_2`, `_3`...)가
차례로 그 아래쪽 내용입니다. 재시도/중복이 아니므로 모든 번호를 그대로 보존하며, 발표자료에서는
필요한 구간의 캡처를 순서대로 이어 붙이거나 각각 별도 슬라이드로 사용하면 됩니다.

---

## 2. UI 변경으로 재캡처가 필요했던 기존 화면 — 재캡처 완료

| 번호 | 화면 이름 | 재캡처된 최신 파일 | 구버전 파일(보존용) | 비고 |
|----|----------|------------------|-------------------|------|
| 02 | 등록 서버 목록 / 서버 등록 및 진단 | `02_servers_list_1.png`, `_2.png` (스크롤 연속 2장) | `old_02_servers_list.png` | 구버전은 단일 다크 테마·이모지 아이콘·버튼 미구분 UI. 삭제하지 않고 `old_` 접두어로 이름만 변경해 보존 |
| 03 | 서버 진단 상세 | `03_server_scan_detail_1.png` ~ `_5.png` (스크롤 연속 5장) | `old_03_server_scan_detail.png` | 구버전은 UI 개선 이전 KPI 카드 디자인. 동일하게 `old_` 접두어로 보존 |

참고: `artifacts/screenshots/dashboard/test_main.png`은 자동 캡처 테스트 중 생성된
임시 파일로, 발표자료에는 사용하지 않습니다(그대로 두거나 삭제해도 무방).

VM 콘솔 캡처 3종(`01_vm_login.png`, `01_vm_install_error.png`, `01_vm_recovery.png`)은
이번 UI 변경과 무관한 VM 부팅/복구 기록이므로 재캡처 대상이 아니었습니다.

---

## 3. 최종 캡처 완료 체크리스트 (발표자료 제작용, 12개 화면 기준)

웹 대시보드 9개 화면(일부는 스크롤 연속 캡처로 여러 장) + VM 콘솔 3개 = 총 12개 화면, 실제 파일 수는 연속 캡처 포함 25장입니다.

- [x] 01_vm_login.png — Ubuntu 로그인 화면 (VM 콘솔)
- [x] 01_vm_install_error.png — Ubuntu 설치 오류 화면 (VM 콘솔)
- [x] 01_vm_recovery.png — **VM 복구 재부팅 로그** 화면 (VM 콘솔). 주의: "복구 완료"를 보여주는 로그인/데스크톱 화면이 아니라, 복구 재부팅 당시의 커널 부팅 로그(dmesg) 화면입니다. 발표자료 캡션은 "VM 복구 재부팅 로그"로 표기하세요.
- [x] 02_servers_list_1.png, 02_servers_list_2.png — 서버 등록 및 진단 (스크롤 연속 2장)
- [x] 03_server_scan_detail_1.png ~ 03_server_scan_detail_5.png — 서버 진단 상세 (스크롤 연속 5장)
- [x] 04_dashboard_main_1.png ~ 04_dashboard_main_3.png — 전체 대시보드 (스크롤 연속 3장)
- [x] 05_history.png — 진단 이력
- [x] 06_compare_select.png — 조치 전후 비교 선택
- [x] 07_compare_result_B_to_C_1.png, 07_compare_result_B_to_C_2.png — 조치 전후 비교 결과 (스크롤 연속 2장)
- [x] 08_scan_detail_server_1.png ~ 08_scan_detail_server_5.png — 서버 진단 상세(최신) (스크롤 연속 5장)
- [x] 09_scan_detail_web_1.png, 09_scan_detail_web_2.png — 웹 보안 진단 상세 (스크롤 연속 2장)
- [x] 10_baseline_changes.png — 설정 변경 감시 이력

보존용(발표자료 미사용): `old_02_servers_list.png`, `old_03_server_scan_detail.png`(UI 개선 이전 구버전),
`test_main.png`(자동 캡처 테스트 중 생성된 임시 파일).

**12개 화면 모두 확보 완료.** 미확보 항목 없음.
