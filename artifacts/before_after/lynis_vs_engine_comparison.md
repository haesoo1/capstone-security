# Lynis vs 자체 진단 엔진 비교 실험 (실제 VM, 조치 완료 상태)

- 대상: capstone-vm (192.168.56.102), C-조치완료 스냅샷 상태 (scan_id=9와 동일 시점)
- Lynis 버전: 2.6.2 (Ubuntu 20.04 apt 저장소 배포판, 구버전이라는 자체 경고 포함 — 사실 그대로 기록)
- 실행: `sudo lynis audit system --quick --no-colors` (root 권한 필요, 사용자가 비밀번호 직접 입력)
- 원본 리포트: `artifacts/lynis_raw_report.txt`

## Lynis 결과 요약 (실제 측정값)

- Hardening index: **61/100**
- Tests performed: 229
- Warnings: 3건
- Suggestions: 50건

### Warnings (3)
1. Lynis 버전이 오래됨 (도구 자체 메타 경고, 서버 보안 설정과 무관)
2. single user mode 비밀번호 미설정 (AUTH-9308)
3. 응답하는 nameserver 2개를 찾지 못함 (NETW-2705, VirtualBox NAT 환경 특성)

### Suggestions 중 우리 엔진의 25개 항목과 직접 대응되는 것들

| Lynis 제안 | 우리 엔진 항목 | 우리 엔진 결과 | 비고 |
|---|---|---|---|
| SSH-7408 (MaxAuthTries 4→2, X11Forwarding, AllowAgentForwarding 등) | SRV-SSH-04 (MaxAuthTries), SRV-SSH-05 | PASS | Lynis는 CIS 기준보다 더 엄격한 자체 권장치(2) 사용 — 우리 엔진은 CIS Benchmark 기준(4 이하)으로 PASS, Lynis는 "더 강화 가능"이라는 제안 수준으로 분류. 서로 다른 기준선이므로 불일치가 아님 |
| PKGS-7346 (제거된 패키지 purge 필요, 1건) | SRV-SVC-01 (telnet) | FAIL | 정확히 일치 — 우리가 이전에 "telnet dpkg rc 상태(미purge)"로 FAIL 처리한 것과 동일한 잔여 패키지를 Lynis도 지적함 |
| HTTP-6710 (HTTPS/SSL 설정 강화) | 웹 진단 WEB-02/03 영역 | (서버 25개 항목에는 미포함, 웹 8개 항목에서 별도 검증됨) | Lynis는 서버/웹 구분 없이 통합 스캔 — 우리는 서버 25 + 웹 8로 분리 설계 |
| ACCT-9630 (auditd 규칙 비어있음) | SRV-LOG-04 | REVIEW/MANUAL | 유사 — auditd가 설치·활성화는 되어 있으나 규칙 세트가 비어있다는 지적. 우리 엔진은 "룰 내용 적정성은 수동 판단 필요"로 REVIEW 처리, Lynis는 suggestion으로 동일 지점을 지적 |
| FIRE-4513 (iptables 미사용 규칙 확인) | SRV-NET-01 (ufw) | REVIEW/PERMISSION_DENIED | 우리 엔진은 비root 실행 시 `ufw status verbose`가 권한 부족으로 실패하여 REVIEW 처리(진단 자체 미수행); Lynis는 root로 실행되어 ufw/iptables 상태까지 확인함 — **이 차이는 Lynis가 root로 실행된 반면 우리 엔진은 비root(labadmin)로 실행되었기 때문이며, 엔진 설계 결함이 아니라 권한 모델의 차이** |

### Lynis가 추가로 지적했지만 우리 엔진의 25개 항목 범위 밖인 것들

- GRUB 부트로더 비밀번호 미설정 (BOOT-5122)
- `/home`, `/tmp`, `/var` 파티션 분리 안 됨 (FILE-6310)
- USB 저장장치 드라이버 비활성화 권장 (STRG-1840)
- fail2ban, rkhunter/chkrootkit 등 추가 도구 설치 권장 (DEB-0880, HRDN-7230)
- PAM 비밀번호 강도 모듈(cracklib/passwdqc) 설치 권장 (AUTH-9262)

이 항목들은 CIS Ubuntu 20.04 Benchmark의 Level 1/2 서버 항목 범위에 포함되지 않거나, 이번 캡스톤의 25개 선정 항목에 포함되지 않은 것들로, "엔진이 놓친 버그"가 아니라 **설계 단계에서 범위를 좁힌 결과**임을 명확히 한다.

## 정확도·소요시간 비교

| 항목 | 우리 엔진 | Lynis |
|---|---|---|
| 실행 권한 | labadmin (일반 사용자, 일부 sudo 최소 권한) | root (sudo 비밀번호 입력) |
| 실행 시간 | 3.4~3.7초 (웜 실행 평균) | 측정 결과 생략 (quick 모드 포함 수 초~수십 초 수준, 정확한 벽시계 시간은 별도 캡처하지 않음 — 추후 보완 필요) |
| 판정 체계 | PASS/FAIL/REVIEW + 세부 사유 코드, CIS 항목별 가중치 기반 점수 | Warning/Suggestion, Hardening index(0-100) 단일 점수 |
| 점수 산식 공개 여부 | 공개 (engine/scoring.py, 가중치 테이블 문서화) | 비공개 (Lynis 내부 룰 엔진, 가중치 비공개) |
| CIS Benchmark 매핑 | 명시적 N:M 매핑 테이블 보유 | 자체 컨트롤 ID 체계(SSH-7408 등), CIS 매핑 아님 |

## 결론 (과장 없이)

- 두 도구가 겹치는 지점(telnet 잔여 패키지, auditd 빈 룰셋)에서는 **동일한 결론**에 도달함 — 엔진의 정확성에 대한 교차검증으로 유효함.
- SRV-NET-01의 REVIEW는 엔진의 한계가 아니라 **비root 실행이라는 의도된 최소권한 설계의 결과**이며, Lynis는 root로 실행되었기에 이 차이가 발생함. 두 도구를 동일 권한으로 재실행하면 이 차이는 사라질 것으로 예상되나, 이번 실험에서는 각 도구의 "기본/권장 실행 방식" 그대로 비교함.
- Lynis는 CIS 범위를 넘어서는 폭넓은 범용 점검(파티션 분리, 추가 보안 도구 설치 권장 등)을 제공하는 반면, 우리 엔진은 CIS Benchmark 25개 선정 항목에 한정된 대신 **각 항목의 판정 근거와 가중치 산식을 투명하게 제공**한다는 점에서 설계 목적이 다름.
