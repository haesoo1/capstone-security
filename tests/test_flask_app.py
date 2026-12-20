"""Flask 라우트 스모크 테스트. 임시 SQLite로 격리하며 실제 서버에 연결하지 않는다."""
import os
import tempfile
from pathlib import Path

import pytest

import db.database as dbmod
from app import create_app


@pytest.fixture
def client(monkeypatch):
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    tmp = Path(path)
    dbmod.init_db(tmp)
    monkeypatch.setattr(dbmod, "DB_PATH", tmp)
    app = create_app()
    app.config["TESTING"] = True
    app.secret_key = "test"
    with app.test_client() as c:
        yield c
    tmp.unlink()


def test_dashboard_empty(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "전체 대시보드".encode() in res.data


def test_register_server(client):
    res = client.post("/servers", data={
        "name": "테스트VM", "host": "192.168.56.50", "port": "22",
        "ssh_username": "labadmin", "ssh_key_path": "vm_lab/ssh/capstone_vm_key",
        "role": "A-기본설치", "description": "",
    }, follow_redirects=True)
    assert res.status_code == 200
    assert "테스트VM".encode() in res.data


def test_scan_with_unreachable_host_does_not_crash(client):
    # 포트 자체가 닫혀 있어 즉시 'connection refused'가 나는 주소를 사용 (라우팅 가능하지만
    # 응답 없는 주소는 OS 레벨에서 TCP 타임아웃이 수십 초~분 단위로 걸릴 수 있어 테스트에 부적합)
    client.post("/servers", data={
        "name": "없는서버", "host": "127.0.0.1", "port": "1",
        "ssh_username": "labadmin", "ssh_key_path": "vm_lab/ssh/capstone_vm_key",
        "role": "", "description": "",
    })
    res = client.get("/servers")
    assert res.status_code == 200
    # 서버 ID 1을 스캔 시도 -> SSH 연결 실패해도 500 에러 없이 처리되어야 함
    res2 = client.post("/servers/1/scan", follow_redirects=True)
    assert res2.status_code == 200


def test_history_and_dashboard_render(client):
    assert client.get("/history").status_code == 200
    assert client.get("/servers").status_code == 200


def test_history_renders_with_a_real_scan_present(client):
    """회귀 테스트: history.html이 servers_by_id(Row 객체 dict)에 .get()을 쓰다가
    'sqlite3.Row has no attribute get'으로 500이 났던 버그(실제 VM 데이터로 처음 노출됨)."""
    client.post("/servers", data={
        "name": "실데이터서버", "host": "127.0.0.1", "port": "1",
        "ssh_username": "labadmin", "ssh_key_path": "vm_lab/ssh/capstone_vm_key",
        "role": "", "description": "",
    })
    client.post("/servers/1/scan", follow_redirects=True)  # REVIEW투성이 결과라도 scans 레코드 하나가 생김
    res = client.get("/history")
    assert res.status_code == 200
    assert "실데이터서버".encode() in res.data


def test_dashboard_renders_score_trend_with_two_or_more_scans(client):
    """회귀 테스트: 대시보드 점수 추이 그래프(score_trend)는 같은 서버에 서버 진단이
    2회 이상 있어야 그려진다. 1회만 있을 때/0회일 때 500이 나지 않는지도 함께 확인."""
    client.post("/servers", data={
        "name": "추이서버", "host": "127.0.0.1", "port": "1",
        "ssh_username": "labadmin", "ssh_key_path": "vm_lab/ssh/capstone_vm_key",
        "role": "", "description": "",
    })
    assert client.get("/").status_code == 200  # 스캔 0회
    client.post("/servers/1/scan", follow_redirects=True)
    assert client.get("/").status_code == 200  # 스캔 1회
    client.post("/servers/1/scan", follow_redirects=True)
    res = client.get("/")
    assert res.status_code == 200  # 스캔 2회 이상 — trend_chart SVG 경로 실행
