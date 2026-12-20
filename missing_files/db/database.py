"""SQLite 연결 및 저장 헬퍼. 민감 정보(개인키 내용, 패스워드, 해시된 패스워드, 설정파일 원문 전체)는
저장하지 않는다 — docs/DATA_MODEL.md, docs/PROJECT_PLAN_REVISED.md 5-5절 참고."""
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "db" / "capstone.sqlite3"
SCHEMA_PATH = ROOT / "db" / "schema.sql"


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | None = None) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def add_server(conn, name: str, host: str, port: int = 22, ssh_username: str | None = None,
               ssh_key_path: str | None = None, description: str = "", role: str = "") -> int:
    cur = conn.execute(
        "INSERT INTO servers (name, host, port, ssh_username, ssh_key_path, description, role) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (name, host, port, ssh_username, ssh_key_path, description, role),
    )
    conn.commit()
    return cur.lastrowid


def save_scan(conn, server_id: int, scan_type: str, results, score_result,
              duration_ms: int, is_real_target: bool = True, note: str = "") -> int:
    """results: list[engine.models.ItemResult], score_result: engine.scoring.ScoreResult"""
    cur = conn.execute(
        "INSERT INTO scans (server_id, scan_type, duration_ms, score, coverage, safe_weight, "
        "vuln_weight, safe_count, vuln_count, review_count, applicable_count, is_real_target, note) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (server_id, scan_type, duration_ms, score_result.score, score_result.coverage,
         score_result.safe_weight, score_result.vuln_weight, score_result.safe_count,
         score_result.vuln_count, score_result.review_count, score_result.applicable_count,
         1 if is_real_target else 0, note),
    )
    scan_id = cur.lastrowid
    for r in results:
        conn.execute(
            "INSERT INTO scan_results (scan_id, item_id, verdict, review_reason, current_value, "
            "expected_value, reason_text, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, r.item_id, r.verdict.value,
             r.review_reason.value if r.review_reason else None,
             r.current_value, r.expected_value, r.reason_text, r.duration_ms),
        )
    conn.commit()
    return scan_id


def list_servers(conn):
    return conn.execute("SELECT * FROM servers ORDER BY id").fetchall()


def list_scans(conn, server_id: int | None = None):
    if server_id is not None:
        return conn.execute(
            "SELECT * FROM scans WHERE server_id=? ORDER BY executed_at DESC", (server_id,)
        ).fetchall()
    return conn.execute("SELECT * FROM scans ORDER BY executed_at DESC").fetchall()


def get_scan_results(conn, scan_id: int):
    return conn.execute(
        "SELECT * FROM scan_results WHERE scan_id=? ORDER BY item_id", (scan_id,)
    ).fetchall()


def get_latest_scan(conn, server_id: int, scan_type: str = "server"):
    return conn.execute(
        "SELECT * FROM scans WHERE server_id=? AND scan_type=? ORDER BY executed_at DESC LIMIT 1",
        (server_id, scan_type),
    ).fetchone()


def save_baseline(conn, server_id: int, snapshots, approved: bool = True) -> None:
    """snapshots: list[engine.baseline.FileSnapshot]. 같은 server_id/path/captured_at 조합은
    UNIQUE 제약이 있으므로 호출 간 1초 이상 간격을 두거나 한 번에 커밋하는 것을 전제로 한다."""
    for s in snapshots:
        conn.execute(
            "INSERT INTO baseline_files (server_id, path, sha256, mode, owner, group_name, "
            "exists_flag, approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (server_id, s.path, s.sha256, s.mode, s.owner, s.group,
             1 if s.exists else 0, 1 if approved else 0),
        )
    conn.commit()


def get_latest_baseline(conn, server_id: int):
    """서버별로 각 path의 가장 최근(승인된) 스냅샷만 모아 반환한다."""
    rows = conn.execute(
        "SELECT * FROM baseline_files WHERE server_id=? AND approved=1 "
        "ORDER BY path, captured_at DESC", (server_id,),
    ).fetchall()
    latest_by_path = {}
    for row in rows:
        if row["path"] not in latest_by_path:
            latest_by_path[row["path"]] = row
    return list(latest_by_path.values())


def save_baseline_changes(conn, server_id: int, changes) -> None:
    """changes: list[engine.baseline.FileChange]"""
    for c in changes:
        conn.execute(
            "INSERT INTO baseline_changes (server_id, path, change_type, old_value, new_value) "
            "VALUES (?, ?, ?, ?, ?)",
            (server_id, c.path, c.change_type, c.old_value, c.new_value),
        )
    conn.commit()


def list_baseline_changes(conn, server_id: int | None = None):
    if server_id is not None:
        return conn.execute(
            "SELECT * FROM baseline_changes WHERE server_id=? ORDER BY detected_at DESC", (server_id,),
        ).fetchall()
    return conn.execute("SELECT * FROM baseline_changes ORDER BY detected_at DESC").fetchall()
