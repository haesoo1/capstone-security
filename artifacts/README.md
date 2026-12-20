# artifacts 폴더 규칙

발표자료 제작에 쓰일 실측 자료 모음. **이 폴더의 어떤 파일도 가짜/추정 데이터를 담지 않는다.**

## 실제 VM 데이터 vs 단위 테스트 가상 데이터 구분

모든 파일명은 다음 접두사 중 하나로 시작한다.

- `real_vm_` : 실제 VirtualBox/SSH로 접속한 Ubuntu 서버에서 측정한 결과
- `mock_` : pytest 단위 테스트용으로 만든 가상 입력/출력(실제 서버 값 아님)

예: `real_vm_scan_result_2026-12-20.json`, `mock_sshd_config_sample.txt`

## 하위 폴더
- `screenshots/` — 기능별 실행 화면 (Flask 대시보드 등)
- `architecture/` — 시스템 아키텍처, 진단 처리 흐름도 (Mermaid 소스 + 이미지)
- `performance/` — 성능 평가 CSV/JSON/Markdown (STEP 7, 실측치만)
- `before_after/` — 조치 전후 비교 (STEP 7, B/C 서버 실측)
