-- SQLite 스키마. docs/DATA_MODEL.md의 판정 구조를 그대로 반영한다.

CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    ssh_username TEXT,
    ssh_key_path TEXT,            -- 개인키 "내용"이 아니라 로컬 경로만 저장
    description TEXT,
    role TEXT,                    -- 예: 'A-기본설치', 'B-취약설정', 'C-조치완료'
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('server', 'web')),
    executed_at TEXT NOT NULL DEFAULT (datetime('now')),
    duration_ms INTEGER,
    score REAL,              -- NULL = N/A (분모 0)
    coverage REAL,           -- NULL = 적용대상 0개
    safe_weight INTEGER,
    vuln_weight INTEGER,
    safe_count INTEGER,
    vuln_count INTEGER,
    review_count INTEGER,
    applicable_count INTEGER,
    is_real_target INTEGER NOT NULL DEFAULT 1,  -- 0이면 가상/테스트 데이터(발표자료용 구분)
    note TEXT
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    item_id TEXT NOT NULL,            -- 예: 'SRV-ACC-01' 또는 'WEB-01'
    verdict TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'REVIEW')),
    review_reason TEXT CHECK (review_reason IN ('MANUAL', 'ERROR', 'NOT_APPLICABLE', 'PERMISSION_DENIED', 'UNSUPPORTED')),
    current_value TEXT,
    expected_value TEXT,
    reason_text TEXT,
    duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT,
    mode TEXT,
    owner TEXT,
    group_name TEXT,
    exists_flag INTEGER NOT NULL DEFAULT 1,
    captured_at TEXT NOT NULL DEFAULT (datetime('now')),
    approved INTEGER NOT NULL DEFAULT 1,  -- 관리자 승인 후 기준선 갱신 (docs 5-7절)
    UNIQUE(server_id, path, captured_at)
);

CREATE TABLE IF NOT EXISTS baseline_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    change_type TEXT NOT NULL,   -- 'hash', 'permission', 'owner', 'group', 'created', 'deleted'
    old_value TEXT,
    new_value TEXT,
    detected_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_scans_server ON scans(server_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_baseline_files_server ON baseline_files(server_id);
