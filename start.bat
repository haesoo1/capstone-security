@echo off
REM CIS Benchmark 서버 보안 진단 대시보드 - 실행 스크립트 (Windows)
cd /d "%~dp0"

if not exist venv (
    echo [1/3] 가상환경이 없습니다. 생성 중...
    python -m venv venv
)

echo [2/3] 의존 패키지 설치 확인 중...
venv\Scripts\python.exe -m pip install -q -r requirements.txt

echo [3/3] Flask 서버를 시작합니다...
echo 브라우저에서 http://127.0.0.1:5000 으로 접속하세요. 종료하려면 이 창에서 Ctrl+C.
venv\Scripts\python.exe run.py
