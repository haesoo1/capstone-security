"""DB 레이어 테스트 (임시 SQLite 파일 사용, 실제 서버 데이터 아님)."""
import os
import tempfile
from pathlib import Path

from db.database import (add_server, get_connection, get_latest_scan, get_scan_results,
                          init_db, list_scans, list_servers, save_scan)
from engine.models import ItemResult, ReviewReason, Verdict
from engine.scoring import ScoreResult


def make_temp_db():
    fd, path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)  # Windows에서 핸들을 열어두면 파일 잠금이 걸려 이후 unlink가 실패함
    tmp = Path(path)
    init_db(tmp)
    return tmp


def test_add_and_list_server():
    db = make_temp_db()
    conn = get_connection(db)
    sid = add_server(conn, "테스트서버", "192.168.56.10", role="A-기본설치")
    servers = list_servers(conn)
    assert len(servers) == 1
    assert servers[0]["name"] == "테스트서버"
    assert sid == servers[0]["id"]
    conn.close()
    db.unlink()


def test_save_scan_and_results_roundtrip():
    db = make_temp_db()
    conn = get_connection(db)
    sid = add_server(conn, "테스트서버", "192.168.56.10")
    results = [
        ItemResult("SRV-ACC-01", Verdict.PASS, None, "365", "<=365", "기준 충족", 12),
        ItemResult("SRV-ACC-02", Verdict.FAIL, None, "8", ">=14", "짧음", 8),
        ItemResult("SRV-ACC-03", Verdict.REVIEW, ReviewReason.MANUAL, "-", "-", "수동 확인", 5),
    ]
    score = ScoreResult(score=66.7, coverage=66.7, safe_weight=3, vuln_weight=3,
                         review_count=1, safe_count=1, vuln_count=1, applicable_count=3)
    scan_id = save_scan(conn, sid, "server", results, score, duration_ms=100, is_real_target=False)
    scans = list_scans(conn, sid)
    assert len(scans) == 1
    assert scans[0]["is_real_target"] == 0  # mock 데이터 구분 확인
    saved_results = get_scan_results(conn, scan_id)
    assert len(saved_results) == 3
    assert {r["verdict"] for r in saved_results} == {"PASS", "FAIL", "REVIEW"}
    latest = get_latest_scan(conn, sid, "server")
    assert latest["id"] == scan_id
    conn.close()
    db.unlink()
