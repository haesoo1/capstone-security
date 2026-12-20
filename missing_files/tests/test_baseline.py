"""설정 변경 감시(engine/baseline.py) 단위 테스트. 전부 MockExecutor를 이용한 가상 데이터."""
from engine.baseline import (FileSnapshot, affected_item_ids, capture_snapshots,
                              compare_snapshots, load_monitored_paths, snapshot_file)
from tests.mock_executor import MockExecutor, ok


def test_load_monitored_paths_excludes_comment_and_empty():
    paths = load_monitored_paths()
    assert "/etc/passwd" in paths
    assert "/etc/shadow" in paths
    assert not any(p.startswith("(") for p in paths)
    assert "" not in paths


def test_snapshot_file_existing():
    ex = MockExecutor([
        ("stat -Lc", ok("0644 root root")),
        ("sha256sum", ok("abc123  /etc/passwd")),
    ])
    snap = snapshot_file(ex, "/etc/passwd")
    assert snap.exists is True
    assert snap.sha256 == "abc123"
    assert snap.mode == "0644"
    assert snap.owner == "root"
    assert snap.group == "root"


def test_snapshot_file_missing():
    ex = MockExecutor([], default=ok(returncode=1))
    snap = snapshot_file(ex, "/etc/nonexistent")
    assert snap.exists is False
    assert snap.sha256 is None


def test_snapshot_file_permission_denied_falls_back_to_helper():
    ex = MockExecutor([
        ("stat -Lc", ok("0600 root root")),
        ("sudo -n /usr/local/sbin/cis-baseline-hash", ok("abc123  /etc/shadow")),
        ("sha256sum", ok(returncode=1, stderr="sha256sum: /etc/shadow: Permission denied")),
    ])
    snap = snapshot_file(ex, "/etc/shadow")
    assert snap.exists is True
    assert snap.sha256 == "abc123"
    assert snap.hash_error is None


def test_snapshot_file_permission_denied_and_helper_also_fails_records_error():
    ex = MockExecutor([
        ("stat -Lc", ok("0600 root root")),
        ("sha256sum", ok(returncode=1, stderr="sha256sum: /etc/shadow: Permission denied")),
        ("sudo -n", ok(returncode=1, stderr="sudo: a password is required")),
    ])
    snap = snapshot_file(ex, "/etc/shadow")
    assert snap.exists is True
    assert snap.sha256 is None
    assert snap.hash_error == "permission_denied"


def test_compare_snapshots_detects_hash_change():
    old = [FileSnapshot("/etc/passwd", True, "hash1", "0644", "root", "root")]
    new = [FileSnapshot("/etc/passwd", True, "hash2", "0644", "root", "root")]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "hash"
    assert changes[0].old_value == "hash1"
    assert changes[0].new_value == "hash2"


def test_compare_snapshots_detects_permission_change():
    old = [FileSnapshot("/etc/shadow", True, "h", "0640", "root", "shadow")]
    new = [FileSnapshot("/etc/shadow", True, "h", "0644", "root", "shadow")]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "permission"


def test_compare_snapshots_detects_owner_and_group_change():
    old = [FileSnapshot("/etc/ssh/sshd_config", True, "h", "0600", "root", "root")]
    new = [FileSnapshot("/etc/ssh/sshd_config", True, "h", "0600", "attacker", "attacker")]
    changes = compare_snapshots(old, new)
    types = {c.change_type for c in changes}
    assert types == {"owner", "group"}


def test_compare_snapshots_detects_deleted_file():
    old = [FileSnapshot("/etc/crontab", True, "h", "0600", "root", "root")]
    new = [FileSnapshot("/etc/crontab", False, None, None, None, None)]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "deleted"


def test_compare_snapshots_detects_created_file():
    old = [FileSnapshot("/etc/cron.allow", False, None, None, None, None)]
    new = [FileSnapshot("/etc/cron.allow", True, "h", "0640", "root", "root")]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "created"


def test_compare_snapshots_no_change_when_identical():
    old = [FileSnapshot("/etc/passwd", True, "h", "0644", "root", "root")]
    new = [FileSnapshot("/etc/passwd", True, "h", "0644", "root", "root")]
    assert compare_snapshots(old, new) == []


def test_compare_snapshots_both_missing_is_not_a_change():
    old = [FileSnapshot("/etc/cron.deny", False, None, None, None, None)]
    new = [FileSnapshot("/etc/cron.deny", False, None, None, None, None)]
    assert compare_snapshots(old, new) == []


def test_compare_snapshots_both_unreadable_is_not_recorded_as_change():
    """둘 다 권한 부족으로 해시를 못 읽은 경우, 매 점검마다 DB에 쌓이지 않아야 한다(노이즈 방지)."""
    old = [FileSnapshot("/etc/shadow", True, None, "0640", "root", "shadow", hash_error="permission_denied")]
    new = [FileSnapshot("/etc/shadow", True, None, "0640", "root", "shadow", hash_error="permission_denied")]
    assert compare_snapshots(old, new) == []


def test_compare_snapshots_hash_becomes_verifiable():
    """이전엔 권한 부족으로 해시가 None이었다가 이번엔 실제 해시가 확보된 경우.
    내용이 바뀌었는지는 판단 보류이므로 'hash'(FAIL)가 아니라 'hash_now_verifiable'이어야 한다."""
    old = [FileSnapshot("/etc/shadow", True, None, "0640", "root", "shadow", hash_error="permission_denied")]
    new = [FileSnapshot("/etc/shadow", True, "realhash", "0640", "root", "shadow")]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "hash_now_verifiable"
    assert changes[0].old_value is None
    assert changes[0].new_value == "realhash"


def test_compare_snapshots_hash_becomes_unverifiable():
    """이전엔 해시를 읽을 수 있었는데 이번엔 권한을 잃은 경우(의심스러운 신호로 기록)."""
    old = [FileSnapshot("/etc/shadow", True, "realhash", "0640", "root", "shadow")]
    new = [FileSnapshot("/etc/shadow", True, None, "0640", "root", "shadow", hash_error="permission_denied")]
    changes = compare_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == "hash_now_unverifiable"
    assert changes[0].old_value == "realhash"
    assert changes[0].new_value is None


def test_affected_item_ids_maps_changed_path_to_items():
    old = [FileSnapshot("/etc/ssh/sshd_config", True, "h1", "0600", "root", "root")]
    new = [FileSnapshot("/etc/ssh/sshd_config", True, "h2", "0600", "root", "root")]
    changes = compare_snapshots(old, new)
    ids = affected_item_ids(changes)
    assert "SRV-SSH-01" in ids
    assert "SRV-SSH-05" in ids
    assert "SRV-ACC-01" not in ids


def test_affected_item_ids_empty_when_no_changes():
    assert affected_item_ids([]) == []


def test_capture_snapshots_expands_glob_pattern():
    ex = MockExecutor([
        ("find /etc/ssh/sshd_config.d", ok("/etc/ssh/sshd_config.d/50-custom.conf\n")),
        ("stat -Lc", ok("0600 root root")),
        ("sha256sum", ok("deadbeef  x")),
    ])
    snaps = capture_snapshots(ex, patterns=["/etc/ssh/sshd_config.d/*.conf"])
    assert len(snaps) == 1
    assert snaps[0].path == "/etc/ssh/sshd_config.d/50-custom.conf"


def test_capture_snapshots_dedupes_overlapping_patterns():
    ex = MockExecutor([
        ("stat -Lc", ok("0644 root root")),
        ("sha256sum", ok("h  x")),
    ])
    snaps = capture_snapshots(ex, patterns=["/etc/passwd", "/etc/passwd"])
    assert len(snaps) == 1
