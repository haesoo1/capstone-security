# 읽기 전용 안전성 검증 (실제 VM, Ubuntu 20.04.6 LTS capstone-vm)

- 대상: `192.168.56.102` (capstone-ubuntu2004, SSH 키 인증)
- 방법: 서버 진단 25개 실행 **전**과 **후**에 49개 주요 설정 파일의 SHA-256 해시 + 권한 + 소유자 + 그룹을 스냅샷으로 캡처(`engine/baseline.py`)하여 비교.
- 전: `real_vm_baseline_before_scan.json`
- 후: `real_vm_baseline_after_scan.json`

## 결과

49개 파일 중 **2개만 변경 감지**, 둘 다 설정 파일이 아니라 **로그 파일**(`/var/log/syslog`, `/var/log/auth.log`)의 해시 변경이었다.

| 파일 | 변경 종류 | 원인 |
|---|---|---|
| /var/log/syslog | hash | SSH 접속·명령 실행 자체가 syslog에 기록됨(OS의 정상 로깅 동작) |
| /var/log/auth.log | hash | SSH 인증 시도가 auth.log에 기록됨(OS의 정상 로깅 동작) |

**이 2건은 진단 엔진이 설정을 변경한 것이 아니라, SSH로 접속해 명령을 실행하는 행위 자체가 로그에 남는 부작용이다.** 진단 대상인 실제 설정 파일(`/etc/passwd`, `/etc/shadow`, `/etc/ssh/sshd_config`, `/etc/sysctl.conf` 등 47개)은 권한·소유자·그룹·해시 전부 변경 없음을 확인했다.

## 결론

서버 진단 엔진(`engine/diagnose.py` + `engine/checks/*.py`)은 **조회 전용 명령만 실행하며, 대상 서버의 실제 설정을 변경하지 않는다**는 것을 실측으로 확인했다. (로그 파일에 접속 기록이 남는 것은 모든 SSH 세션에서 발생하는 정상 동작이며 진단 엔진 고유의 부작용이 아니다.)

검증 일시: 2026-12-14 (UTC 기준 서버 로그 타임스탬프와 별도로, 실행 시각은 본 세션 기준)
