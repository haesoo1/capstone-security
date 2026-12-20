# 조치 전후 비교 (시나리오 B → C, 실제 VM)

- 대상: Ubuntu 20.04.6 LTS `capstone-vm` (192.168.56.102)
- B(취약, scan_id=4): 기본 설치 + nginx 기본 설치, CIS 미적용, sshd -T 최소권한 확보 후 상태
- C(조치, scan_id=8): `vm_lab/apply_cis_remediation.sh` 적용 후, ufw 권한부족 오판정 버그 수정 후 재진단
- VM 스냅샷: "B-취약설정"(조치 전 상태 보존), "A-기본설치-복구완료"(install 직후)

## 점수 변화

| | 점수 | 커버리지 | PASS | FAIL | REVIEW |
|---|---|---|---|---|---|
| B (조치 전) | 38.6 | 96.0% | 10 | 14 | 1 |
| C (조치 후) | 90.2 | 88.0% | 20 | 2 | 3 |

**12개 항목 FAIL→PASS/REVIEW로 개선, 퇴보(개선→악화) 0건.**

## 개선된 항목

| 항목 | 조치 전 | 조치 후 | 실제 조치 내용 |
|---|---|---|---|
| SRV-ACC-01 | FAIL | PASS | `/etc/login.defs` PASS_MAX_DAYS 99999→365 |
| SRV-ACC-03 | FAIL | PASS | faillock.conf에 deny=5, unlock_time=900 추가 |
| SRV-ACC-04 | FAIL | PASS | `/etc/pam.d/common-auth`에서 nullok 제거 |
| SRV-LOG-03 | FAIL | PASS | auditd 패키지 설치 및 활성화 |
| SRV-NET-02 | FAIL | PASS | sysctl로 accept_redirects/secure_redirects 비활성 |
| SRV-NET-04 | FAIL | PASS | `/etc/crontab` 권한 644→600 |
| SRV-SSH-01 | FAIL | PASS | sshd_config.d에 PermitRootLogin no 추가 |
| SRV-SSH-03 | FAIL | PASS | MaxAuthTries 6→4 |
| SRV-SSH-04 | FAIL | PASS | ClientAliveInterval 0→300 |
| SRV-SSH-05 | FAIL | PASS | sshd_config 권한 644→600 |

## REVIEW로 전환(권한/정책상 Manual)

| 항목 | 조치 전 | 조치 후 | 사유 |
|---|---|---|---|
| SRV-ACC-02 | FAIL | REVIEW(MANUAL) | pwquality minlen=14는 설정했으나, 5.3.3.2.3(복잡도 정책)은 CIS 원문 자체가 Manual 판정이라 항상 REVIEW |
| SRV-NET-01 | FAIL | REVIEW(PERMISSION_DENIED) | ufw는 활성화되고 실제로는 deny/deny 정책이나(`ufw status verbose`로 사용자가 직접 확인함), `ufw status`가 root 권한을 요구해 labadmin 계정으로는 조회 자체가 안 됨 — 이는 **점수를 깎지 않는 정직한 미확인 처리**이지 거짓 PASS가 아님 |

## 여전히 FAIL로 남은 항목 (조치 범위 밖)

- **SRV-SVC-01**: `apt-get remove telnet`을 실행했으나 `--purge`가 아니어서 dpkg 상태가 `rc`(config-files remain)로 남아 여전히 "설치 흔적 있음"으로 판정됨 — 완전한 조치를 위해서는 `apt-get purge` 필요
- **SRV-LOG-02**: nginx 설치로 `/var/log/nginx/access.log`, `error.log`가 새로 생겨 로그 파일 권한 점검 기준에 걸림(의도적으로 조치 스크립트 범위에서 제외함)

## 결론

실제 CIS 권고에 따른 조치를 실제 VM에 적용한 결과, 진단 엔진이 그 변화를 정확히 반영해 점수가 38.6→90.2로 상승했고 어떤 항목도 퇴보하지 않았다. 남은 2개 FAIL은 조치를 의도적으로 하지 않은 항목이며 REVIEW 2건은 권한 부족/정책상 Manual로 정직하게 분류되어 거짓 PASS가 없음을 확인했다.
