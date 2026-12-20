"""설정 변경 감시: 주요 설정 파일의 SHA-256 해시 + 권한/소유자/그룹을 기준선으로 저장하고,
이후 주기적으로 다시 측정해 변경 여부를 비교한다.

- 실시간 감시가 아니라 "주기적 비교" 방식이다(마스터 프롬프트 5-6절).
- 기준선은 관리자가 명시적으로 승인(approve_baseline)해야 갱신되며, 자동으로 덮어쓰지 않는다.
- 변경이 감지된 파일과 연관된 진단 항목만 재검사하도록 item_id 목록을 함께 반환한다(전체 재검사 방지).
- glob 패턴(`*.conf`, 디렉터리 등)은 실행기에서 `find`로 실제 파일 목록을 먼저 조회한 뒤 각각 해시한다.
"""
import json
from dataclasses import dataclass
from pathlib import Path

from engine.executor import CommandExecutor
from engine.parse_utils import stat_line

ROOT = Path(__file__).resolve().parent.parent
SERVER_ITEMS_PATH = ROOT / "data" / "definitions" / "server_items.json"


@dataclass
class FileSnapshot:
    path: str
    exists: bool
    sha256: str | None
    mode: str | None  # 8진수 문자열, 예: "0644"
    owner: str | None
    group: str | None
    hash_error: str | None = None  # 'permission_denied' | 'command_failed' | None(정상 또는 파일 없음)
    # DB에는 저장하지 않는 휘발성 필드(스냅샷 비교 1회에만 쓰임). 기본값이 있어 기존 호출부(테스트 포함)는 그대로 동작한다.


@dataclass
class FileChange:
    path: str
    change_type: str
    # 'hash' | 'permission' | 'owner' | 'group' | 'created' | 'deleted'
    # | 'hash_now_verifiable' | 'hash_now_unverifiable' (해시 검증 가능 여부가 바뀐 경우, 내용 변경 여부는 판단하지 않음)
    old_value: str | None
    new_value: str | None


def load_monitored_paths() -> list[str]:
    """server_items.json의 related_files에서 실제 파일 경로만 추출한다.
    디렉터리(/뒤에 아무것도 없는 경로)나 주석성 문자열(괄호로 시작)은 제외한다."""
    data = json.loads(SERVER_ITEMS_PATH.read_text(encoding="utf-8"))
    paths: set[str] = set()
    for item in data["items"]:
        for rf in item.get("related_files", []):
            if rf.startswith("(") or rf == "":
                continue
            paths.add(rf)
    return sorted(paths)


def _expand_glob(ex: CommandExecutor, pattern: str, timeout: int = 10) -> list[str]:
    """'*'나 디렉터리(/로 끝남)가 포함된 패턴을 실제 파일 목록으로 확장한다."""
    if "*" not in pattern and not pattern.endswith("/"):
        return [pattern]
    base = pattern.rstrip("/")
    if pattern.endswith("/"):
        search_root = base
        find_args = ["find", search_root, "-maxdepth", "1", "-type", "f"]
    else:
        # 예: /etc/ssh/sshd_config.d/*.conf -> 디렉터리 + 패턴으로 분리
        parent = "/".join(base.split("/")[:-1])
        name_pattern = base.split("/")[-1]
        find_args = ["find", parent, "-maxdepth", "1", "-type", "f", "-name", name_pattern]
    result = ex.run(find_args, timeout=timeout)
    if not result.ok or result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


BASELINE_HASH_HELPER = "/usr/local/sbin/cis-baseline-hash"
# root 소유 0755 전용 헬퍼. 감시 대상 경로만 해시를 계산하고 그 외는 거부한다.
# sudoers에 "labadmin ALL=(root) NOPASSWD: /usr/local/sbin/cis-baseline-hash" 한 줄만 허용하며,
# sha256sum 자체에는 NOPASSWD를 주지 않는다(최소 권한). vm_lab/cis-baseline-hash에 소스가 있다.


def _extract_sha256(stdout: str) -> str | None:
    stdout = stdout.strip()
    if not stdout:
        return None
    return stdout.split()[0]


def snapshot_file(ex: CommandExecutor, path: str, timeout: int = 10) -> FileSnapshot:
    stat = stat_line(ex, path)
    if stat is None:
        return FileSnapshot(path=path, exists=False, sha256=None, mode=None, owner=None, group=None)
    mode, owner, group = stat

    hash_result = ex.run(["sha256sum", "--", path], timeout=timeout)
    if hash_result.ok and hash_result.returncode == 0 and hash_result.stdout.strip():
        return FileSnapshot(path=path, exists=True, sha256=_extract_sha256(hash_result.stdout),
                             mode=f"{mode:04o}", owner=owner, group=group, hash_error=None)

    # 직접 읽기 실패(권한 부족 등) -> 전용 헬퍼로 재시도(최소 권한 sudo, sshd -T 패턴과 동일 구조)
    helper_result = ex.run(["sudo", "-n", BASELINE_HASH_HELPER, path], timeout=timeout)
    if helper_result.ok and helper_result.returncode == 0 and helper_result.stdout.strip():
        return FileSnapshot(path=path, exists=True, sha256=_extract_sha256(helper_result.stdout),
                             mode=f"{mode:04o}", owner=owner, group=group, hash_error=None)

    error = "permission_denied" if "Permission denied" in (hash_result.stderr or "") else "command_failed"
    return FileSnapshot(path=path, exists=True, sha256=None, mode=f"{mode:04o}", owner=owner, group=group,
                         hash_error=error)


def capture_snapshots(ex: CommandExecutor, patterns: list[str] | None = None) -> list[FileSnapshot]:
    """감시 대상 패턴 목록을 실제 파일로 확장한 뒤 전부 스냅샷을 찍는다."""
    patterns = patterns if patterns is not None else load_monitored_paths()
    snapshots: list[FileSnapshot] = []
    seen: set[str] = set()
    for pattern in patterns:
        for real_path in _expand_glob(ex, pattern):
            if real_path in seen:
                continue
            seen.add(real_path)
            snapshots.append(snapshot_file(ex, real_path))
    return snapshots


def compare_snapshots(old: list[FileSnapshot], new: list[FileSnapshot]) -> list[FileChange]:
    """이전/이후 스냅샷을 비교해 변경 목록을 만든다. (읽기 전용 비교, 어느 쪽도 수정하지 않음)"""
    old_by_path = {s.path: s for s in old}
    new_by_path = {s.path: s for s in new}
    changes: list[FileChange] = []

    for path, new_snap in new_by_path.items():
        old_snap = old_by_path.get(path)
        if old_snap is None:
            if new_snap.exists:
                changes.append(FileChange(path, "created", None, new_snap.sha256))
            continue
        if not old_snap.exists and new_snap.exists:
            changes.append(FileChange(path, "created", None, new_snap.sha256))
            continue
        if old_snap.exists and not new_snap.exists:
            changes.append(FileChange(path, "deleted", old_snap.sha256, None))
            continue
        if not old_snap.exists and not new_snap.exists:
            continue

        old_has_hash = old_snap.sha256 is not None
        new_has_hash = new_snap.sha256 is not None
        if old_has_hash and new_has_hash:
            if old_snap.sha256 != new_snap.sha256:
                changes.append(FileChange(path, "hash", old_snap.sha256, new_snap.sha256))
        elif not old_has_hash and new_has_hash:
            # 이전엔 해시를 못 읽었으나 지금은 읽힘: 내용이 바뀌었는지는 판단 보류(FAIL 아님),
            # 이 시점부터 해시 비교가 가능해졌다는 사실만 1건 기록한다.
            changes.append(FileChange(path, "hash_now_verifiable", None, new_snap.sha256))
        elif old_has_hash and not new_has_hash:
            # 이전엔 읽혔는데 지금은 권한을 잃음: 그 자체가 의심스러운 신호이므로 기록한다.
            changes.append(FileChange(path, "hash_now_unverifiable", old_snap.sha256, None))
        # else: 둘 다 None(둘 다 권한 부족 등으로 검증 불가) -> 매 점검마다 반복 기록하지 않음(노이즈 방지).
        #       호출부(check_baseline 라우트)가 new_snap.hash_error를 이용해 "현재 검증 불가 목록"을
        #       DB에 쓰지 않고 그 요청-응답 1회에 한해 화면에 안내한다.

        if old_snap.mode != new_snap.mode:
            changes.append(FileChange(path, "permission", old_snap.mode, new_snap.mode))
        if old_snap.owner != new_snap.owner:
            changes.append(FileChange(path, "owner", old_snap.owner, new_snap.owner))
        if old_snap.group != new_snap.group:
            changes.append(FileChange(path, "group", old_snap.group, new_snap.group))

    for path, old_snap in old_by_path.items():
        if path not in new_by_path and old_snap.exists:
            changes.append(FileChange(path, "deleted", old_snap.sha256, None))

    return changes


def affected_item_ids(changes: list[FileChange]) -> list[str]:
    """변경된 파일 경로와 related_files가 겹치는 항목 ID만 골라낸다 (전체 재검사 방지)."""
    if not changes:
        return []
    changed_paths = {c.path for c in changes}
    data = json.loads(SERVER_ITEMS_PATH.read_text(encoding="utf-8"))
    affected = []
    for item in data["items"]:
        related = item.get("related_files", [])
        for rf in related:
            base = rf.rstrip("/*").rstrip("/")
            if any(p == rf or p.startswith(base) for p in changed_paths):
                affected.append(item["id"])
                break
    return affected
