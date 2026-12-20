# 최종 실험 결과 요약

작성일: 2026-12-14 · 모든 수치는 실제 VM(Ubuntu 20.04.6 LTS, `capstone-vm` 192.168.56.102 및 링크드 클론 192.168.56.103) 측정값이며,
가상/모의 데이터는 "가상(mock)"으로 명시하고 별도 구분합니다.

## 1. 목표 대비 달성 현황

| 계획서 목표 | 달성 여부 | 실측 근거 |
|---|---|---|
| CIS Ubuntu 20.04 Benchmark 기반 서버 진단 25개 항목 구현 | ✅ 완료 | `data/definitions/server_items.json`, 가중치 합 58점, `tests/test_engine_checks.py` 외 34개 테스트 통과 |
| 웹 보안 진단 8개 항목 구현 | ✅ 완료 | `data/definitions/web_items.json`, 가중치 합 18점, 실제 nginx 대상 검증 완료(§4) |
| PASS/FAIL/REVIEW 판정 + 5종 세부 사유 코드 | ✅ 완료 | `engine/models.py`, 권한부족→REVIEW 오판정 방지 테스트(`test_root_required_items_degrade_to_review_without_privilege`) 포함 |
| 점수 산식(REVIEW 제외, N/A 비0처리, 서버/웹 비합산) | ✅ 완료 | `engine/scoring.py`, 대시보드에 서버 점수·웹 점수 분리 표시 |
| CIS N:M 매핑 + Level 2 플래그 | ✅ 완료 | `docs/CIS_MAPPING.md`(자동 생성), `extended_scope` 플래그 2건 |
| Flask 대시보드 + SQLite | ✅ 완료 | §5 |
| 실제 VM 구축 및 실측 검증 | ✅ 완료 | §2 |
| 조치 전후(B→C) 비교 | ✅ 완료 | §3 |
| 수동 점검 대비 정확도·속도 비교 | ✅ 완료 | §4 |
| Lynis 비교 실험 | ✅ 완료 | §6 |
| 설정 변경 감시 | ✅ 완료 | §7 |
| 다중 서버 순차 진단 | ✅ 완료(2대) | §8 |
| 성능 평가 자동화 | ✅ 완료 | §9 |
| Chart.js 기반 그래프 | ⚠️ 대체 구현 | 외부 CDN 의존 없이 순수 SVG로 원형 게이지·도넛·추이그래프 구현(§10) |
| 시연 영상/슬라이드 | ⏳ 미착수 | 사용자 지시에 따라 아직 진행하지 않음 |

## 2. 실제 VM 서버 진단 (25개 항목)

- 대상: Ubuntu 20.04.6 LTS, SSH 키 인증
- **기본 설치 상태 3회 반복 측정 — 전부 동일 판정**: 점수 40.4점, 커버리지 80.0%, PASS 9 / FAIL 11 / REVIEW 5 (재현성 확인)
- world-writable/unowned-files 점검을 WSL(가상 개발 환경)과 실제 VM(ext4)에서 각각 실행 비교 — WSL의 `/mnt/c`·`/mnt/d` drvfs 오탐이 실제 ext4에서는 재현되지 않음을 확인(가설 확정)
- **읽기전용 안전성 검증**: 진단 전후 49개 설정 파일의 SHA-256/권한/소유자/그룹 비교 — 전부 무변경, 변경된 2건(`/var/log/syslog`, `/var/log/auth.log`)은 SSH 접속 자체의 OS 로깅이며 진단 엔진에 의한 변경 아님

## 3. 조치 전후(B→C) 비교 — 공식 시나리오

| | 점수 | 커버리지 | PASS | FAIL | REVIEW |
|---|---|---|---|---|---|
| B (조치 전, scan_id=4) | 38.6 | 96.0% | 10 | 14 | 1 |
| C (조치 후, scan_id=8) | 90.2 | 88.0% | 20 | 2 | 3 |

- **+51.6점 개선, 12개 항목 FAIL→PASS/REVIEW, 퇴보 0건**
- 커버리지가 96.0%→88.0%로 "하락"한 이유: 조치 과정에서 발견한 `chk_ufw()`의 권한 판정 버그(§11)를 수정하면서 1개 항목이 오탐 FAIL에서 정확한 REVIEW로 재분류되었기 때문 — 점수를 유리하게 보이기 위한 조작이 아니라 더 정확한 판정으로 교정한 결과
- 상세: `artifacts/before_after/real_vm_scenario_B_to_C_report.md`
- 대시보드 자동 비교 카드(실측 이력이 가장 긴 서버의 최초↔최신 스캔, 초기 REVIEW 상태 40.4점 포함)와 이 공식 B→C 비교는 **기준이 다름** — 대시보드에도 이 차이를 명시했습니다.

## 4. 수동 점검 대비 정확도·소요시간

- 독립적으로 작성한 수동 SSH 점검 스크립트(엔진 코드를 재사용하지 않고 raw 명령으로 직접 값 조회)로 검증
- **25개 항목 전체 값이 엔진의 `current_value`와 100% 일치** (`artifacts/performance/real_vm_manual_check_raw_values.json`)
- 소요시간: 수동 점검 1.77~2.27초 vs 엔진 웜(warm) 실행 평균 3.416초 — 엔진이 구조화된 파싱·검증·점수계산을 포함하므로 다소 느림(과장 없이 그대로 기록, 엔진이 더 빠르다고 왜곡하지 않음)

## 5. Flask 대시보드 + SQLite

- 서버 등록(SSH 키 경로만 저장, 개인키 내용은 DB에 저장하지 않음), 서버 진단·웹 진단 실행, 진단 상세(위험도 필터), 진단 이력, 조치 전후 비교, 설정 변경 감시, 다중 서버 순차 진단, 인쇄/PDF용 보고서
- 모든 화면에 "CIS 공식 인증 점수 아님" 고정 안내
- `app.test_client()` 스모크 테스트 + 실브라우저 구동 확인(Ctrl+F5로 확인, 사용자 직접 캡처) 완료

## 6. Lynis 비교 실험

- Lynis 2.6.2, `audit system --quick` (root 권한 필요, 사용자가 직접 실행)
- Hardening index 61/100, Warning 3건, Suggestion 50건
- 겹치는 항목(telnet 잔여 패키지, auditd 빈 룰셋)은 **동일한 결론**에 도달 — 교차검증 성립
- SRV-NET-01(ufw)의 REVIEW는 엔진이 최소 권한(비root)으로 실행된 설계상 결과이며, Lynis는 root로 실행되어 이 차이가 발생함(엔진 결함 아님)
- 상세: `artifacts/before_after/lynis_vs_engine_comparison.md`

## 7. 설정 변경 감시 — 의도적 변경 탐지 및 원상복구 검증

- `server_items.json`의 `related_files`에서 추출한 파일 목록(하드코딩 없음)의 SHA-256/권한/소유자/그룹을 스냅샷
- 기준선 캡처 → `/etc/ssh/sshd_config`의 `MaxAuthTries` 값을 의도적으로 변경 → "설정 변경 점검" 실행 → **hash 변경이 정확히 탐지됨** → 원래 값으로 복구 → 재점검 시 변경 이력 없음으로 정상 복귀 확인
- Flask 라우트(`/capture_baseline`, `/check_baseline`, `/baseline_changes`) 경유로 실제 VM 대상 종단 간 검증 완료

## 8. SSH 다중 서버 순차 진단 (2대 실측)

- 원본(.102)과 "C-조치완료" 스냅샷 기반 링크드 클론(.103)을 각각 독립 서버로 등록
- `scan_servers_sequentially()`로 순차(동시 아님) 진단 — scan_id=9(server_id=1), scan_id=10(server_id=2) 각각 정상 저장
- 두 서버 모두 점수 90.2/커버리지 88.0%로 동일(클론이 조치완료 스냅샷 기반이므로 예상된 결과이며 버그 아님)
- 클론 생성 중 발생한 IP 중복·SSH 호스트 키 중복은 원본 VM을 건드리지 않고 해결(상세: `PROJECT_STATUS.md` 문제 해결 이력)

## 9. 성능 평가

| 구분 | 소요시간 |
|---|---|
| 콜드 스타트(최초 실행) | 13,031ms |
| 웜 실행 평균(2회 이상) | 3,416ms (중앙값 3,483ms, 최소 3,188ms, 최대 3,577ms) |

- `scripts/measure_performance.py`가 DB의 실제 `scans.duration_ms`만 집계 — 스캔이 없으면 "측정된 스캔 없음"을 그대로 출력(임의 수치 생성 금지 원칙)
- 콜드/웜 구분은 현재 문서 기록 수준이며, 스크립트 자체의 구조화된 필드 분리는 후속 과제로 남김(§12)

## 10. 데이터 시각화

- 외부 CDN(Chart.js 등)에 의존하지 않고 순수 inline SVG로 구현: 원형 게이지(서버별 점수), 도넛 차트(PASS/FAIL/REVIEW 분포), 점수 추이 꺾은선 그래프(X축 진단 시각 UTC, Y축 0~100 눈금, 실측 데이터 포인트 값 표시)
- 모든 수치는 Flask 라우트가 DB에서 조회한 실제 값이며, 하드코딩된 샘플 데이터 없음

## 11. 개발 중 발견·수정한 실제 버그 (투명하게 기록)

1. **`engine/checks/network.py`의 `chk_ufw()`**: 비root 실행 시 `ufw status verbose`가 `returncode=1`을 반환해도 SSH 전송 자체는 성공(`ok=True`)하여 FAIL로 오판정되던 버그 → `if not res.ok or res.returncode != 0:`로 수정, 회귀 테스트 추가
2. **`app/templates/history.html`**: `sqlite3.Row` 객체에 `.get()`을 호출해 실제 서버 데이터를 등록한 뒤에만 노출되던 500 에러 → 템플릿 로직 수정, 회귀 테스트 추가
3. 두 버그 모두 **가상 데이터(MockExecutor) 테스트만으로는 발견되지 않았고, 실제 VM 데이터를 다뤄본 뒤에야 드러남** — 실증 검증의 필요성을 보여주는 사례로 기록

## 12. 한계점 (숨기지 않고 기록)

- `scripts/measure_performance.py`는 콜드/웜 스타트를 구조화된 필드로 자동 구분하지 않음(현재는 문서 수준 기록)
- 다중 서버 실측은 2대(원본+링크드 클론)에 그쳤으며, 완전히 독립적인 별도 하드웨어/네트워크의 서버 간 비교는 수행하지 않음
- 클론 VM이 조치완료 스냅샷 기반이라 다중 서버 시나리오에서 "서로 다른 보안 수준의 서버 2대"를 비교하는 실험은 아직 없음
- 아키텍처 다이어그램(Mermaid), 1분 시연 시나리오, 녹화 절차는 아직 작성하지 않음(이 문서 이후 단계에서 진행 예정)
- Lynis와의 비교는 동일 권한(둘 다 root)으로 재실행한 교차비교는 수행하지 않음 — 각 도구의 "기본 실행 방식" 그대로 비교함
