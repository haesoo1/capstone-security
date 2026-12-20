# CIS 매핑표 (자동 생성 — server_items.json 기준)

기준 문서: CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0
대상 OS: Ubuntu Server 20.04.6 LTS

| 자체 ID | 영역 | 위험도 | 가중치 | 한글 제목 | CIS 번호 | CIS 프로파일 | 확장항목 |
|---|---|---|---|---|---|---|---|
| SRV-ACC-01 | 계정·패스워드 | 상 | 3 | 패스워드 최대 사용 기간 | 5.4.1.1 | Level 1 - Server |  |
| SRV-ACC-02 | 계정·패스워드 | 상 | 3 | 최소 패스워드 길이 및 복잡도 | 5.3.3.2.2, 5.3.3.2.3 | Level 1 - Server |  |
| SRV-ACC-03 | 계정·패스워드 | 상 | 3 | 로그인 실패 횟수 제한 | 5.3.3.1.1, 5.3.3.1.2 | Level 1 - Server |  |
| SRV-ACC-04 | 계정·패스워드 | 상 | 3 | 빈 패스워드 계정 존재 여부 | 7.2.2, 5.3.3.4.1 | Level 1 - Server |  |
| SRV-ACC-05 | 계정·패스워드 | 중 | 2 | UID 0 계정이 root뿐인지 확인 | 5.4.2.1 | Level 1 - Server |  |
| SRV-FILE-01 | 파일·디렉터리 권한 | 상 | 3 | /etc/passwd 권한 | 7.1.1 | Level 1 - Server |  |
| SRV-FILE-02 | 파일·디렉터리 권한 | 상 | 3 | /etc/shadow 권한 | 7.1.5 | Level 1 - Server |  |
| SRV-FILE-03 | 파일·디렉터리 권한 | 중 | 2 | 소유자 없는 파일 존재 여부 | 7.1.12 | Level 1 - Server |  |
| SRV-FILE-04 | 파일·디렉터리 권한 | 중 | 2 | 모든 사용자 쓰기 가능 파일 및 스티키 비트 미설정 디렉터리 | 7.1.11 | Level 1 - Server |  |
| SRV-SSH-01 | SSH 설정 | 상 | 3 | root 원격 로그인 제한 | 5.1.20 | Level 1 - Server |  |
| SRV-SSH-02 | SSH 설정 | 상 | 3 | 빈 패스워드 로그인 금지 | 5.1.19 | Level 1 - Server |  |
| SRV-SSH-03 | SSH 설정 | 중 | 2 | 로그인 시도 횟수 제한 | 5.1.16 | Level 1 - Server |  |
| SRV-SSH-04 | SSH 설정 | 중 | 2 | 유휴 세션 자동 종료 관련 설정 | 5.1.7 | Level 1 - Server |  |
| SRV-SSH-05 | SSH 설정 | 중 | 2 | sshd_config 파일 권한 | 5.1.1 | Level 1 - Server |  |
| SRV-SVC-01 | 불필요한 서비스 | 상 | 3 | telnet·rsh 등 평문 통신 관련 서비스 | 2.2.4, 2.2.2 | Level 1 - Server |  |
| SRV-SVC-02 | 불필요한 서비스 | 중 | 2 | FTP·NFS·Samba 등 승인되지 않은 서버 서비스 | 2.1.6, 2.1.9, 2.1.14 | Level 1 - Server |  |
| SRV-SVC-03 | 불필요한 서비스 | 하 | 1 | 서버에 불필요한 GUI 패키지 | 1.7.1, 2.1.20 | Level 2 - Server | O |
| SRV-LOG-01 | 로그·감사 | 중 | 2 | rsyslog 설치 및 동작 | 6.2.3.1, 6.2.3.2 | Level 1 - Server |  |
| SRV-LOG-02 | 로그·감사 | 중 | 2 | 로그 파일 권한 | 6.2.4.1 | Level 1 - Server |  |
| SRV-LOG-03 | 로그·감사 | 중 | 2 | auditd 설치 및 동작 | 6.3.1.1, 6.3.1.2 | Level 2 - Server | O |
| SRV-LOG-04 | 로그·감사 | 하 | 1 | logrotate 설정 | 6.2.3.8 | Level 1 - Server |  |
| SRV-NET-01 | 시스템·네트워크 | 상 | 3 | UFW 방화벽 활성화 및 기본 차단 정책 | 4.2.1, 4.2.4, 4.2.8 | Level 1 - Server |  |
| SRV-NET-02 | 시스템·네트워크 | 중 | 2 | IP 포워딩 및 ICMP 리다이렉트 관련 설정 | 3.3.1, 3.3.5, 3.3.6 | Level 1 - Server |  |
| SRV-NET-03 | 시스템·네트워크 | 중 | 2 | ASLR 활성화 | 1.5.1 | Level 1 - Server |  |
| SRV-NET-04 | 시스템·네트워크 | 중 | 2 | cron 설정 파일 권한 및 사용자 제한 | 2.4.1.2, 2.4.1.9, 2.4.2.1 | Level 1 - Server |  |

항목 수: 25개, 가중치 합계: 58점 (JSON에서 자동 합산)

Level 1 - Server가 아닌 CIS 권고를 포함하는 확장 항목: SRV-SVC-03, SRV-LOG-03

주의: 위 표는 server_items.json을 그대로 읽어 생성한 것이며, CIS 원문의 Audit Procedure 전체 텍스트는 포함하지 않는다 (저작권 고려).