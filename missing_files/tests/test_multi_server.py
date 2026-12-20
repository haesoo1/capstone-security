"""다중 서버 순차 진단(engine/multi_server.py) 단위 테스트.
실제 SSH 접속 대신 127.0.0.1의 닫힌 포트(연결 거부, 빠르게 실패)를 사용해 '연결 실패' 경로를 검증한다."""
import os
import tempfile
from pathlib import Path

import pytest

import db.database as dbmod
from db.database import add_server, get_connection, list_servers
from engine.multi_server import scan_servers_sequentially


@pytest.fixture
def conn():
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    tmp = Path(path)
    dbmod.init_db(tmp)
    c = get_connection(tmp)
    yield c
    c.close()
    tmp.unlink()


def test_one_unreachable_server_does_not_block_others(conn):
    # SSHExecutor는 연결 실패를 체크 함수 단위에서 REVIEW/ERROR로 흡수하므로(engine/diagnose.py의
    # 예외 격리 설계), run_all 자체는 예외를 던지지 않고 항상 완료된다. 따라서 두 서버 모두
    # ok=True(스캔 자체는 "실행됨")이며, 결과 내용이 REVIEW/ERROR인지로 "연결 실패"를 판별한다.
    add_server(conn, "서버A", "127.0.0.1", port=1, ssh_username="x", ssh_key_path="k")
    add_server(conn, "서버B", "127.0.0.1", port=2, ssh_username="x", ssh_key_path="k")
    servers = list_servers(conn)
    items = [{"id": "SRV-ACC-01", "weight": 3, "check_id": "chk_password_max_days"}]

    outcomes = scan_servers_sequentially(conn, servers, items)

    assert len(outcomes) == 2
    assert all(o.ok is True for o in outcomes)  # 스캔 실행 자체는 완료(결과가 전부 REVIEW일 뿐)
    assert outcomes[0].server_name == "서버A"
    assert outcomes[1].server_name == "서버B"
    assert all(o.scan_id is not None for o in outcomes)
    assert all(o.score.review_count == 1 for o in outcomes)  # 연결 실패 -> REVIEW로 기록됨


def test_outcomes_are_independent_per_server(conn):
    """한 서버의 실패가 다음 서버 처리를 막지 않는지 - 리스트 길이와 순서로 확인."""
    for i in range(3):
        add_server(conn, f"서버{i}", "127.0.0.1", port=1, ssh_username="x", ssh_key_path="k")
    servers = list_servers(conn)
    items = [{"id": "SRV-ACC-01", "weight": 3, "check_id": "chk_password_max_days"}]

    outcomes = scan_servers_sequentially(conn, servers, items)
    assert len(outcomes) == 3
    assert [o.server_id for o in outcomes] == [s["id"] for s in servers]
