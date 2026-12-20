"""파일·디렉터리 권한 4개 항목 (SRV-FILE-01~04). CIS 7.1.1, 7.1.5, 7.1.12, 7.1.11."""
from engine.models import ReviewReason, SubCheckResult, Verdict
from engine.parse_utils import stat_line

SCAN_TIMEOUT = 60  # 전체 파일시스템 순회 항목의 타임아웃(초)
EXCLUDE_PATHS = "! -path '/proc/*' ! -path '/sys/*' ! -path '/run/*' ! -path '/snap/*'"


def chk_etc_passwd_perm(ex) -> list[SubCheckResult]:
    st = stat_line(ex, "/etc/passwd")
    if st is None:
        return [SubCheckResult("7.1.1", Verdict.REVIEW, ReviewReason.ERROR, "조회 실패",
                                "mode<=644, root:root", "stat 실행 실패")]
    mode, owner, group = st
    ok = (mode & 0o133) == 0 and owner == "root" and group == "root"
    verdict = Verdict.PASS if ok else Verdict.FAIL
    detail = "기준 충족" if ok else f"mode {oct(mode)} owner {owner} group {group}"
    return [SubCheckResult("7.1.1", verdict, None, f"mode {oct(mode)} {owner}:{group}",
                            "mode<=644, root:root", detail)]


def chk_etc_shadow_perm(ex) -> list[SubCheckResult]:
    st = stat_line(ex, "/etc/shadow")
    if st is None:
        return [SubCheckResult("7.1.5", Verdict.REVIEW, ReviewReason.PERMISSION_DENIED, "조회 실패",
                                "mode<=640, root:(root|shadow)", "stat 실행 실패 (권한 필요 가능)")]
    mode, owner, group = st
    ok = (mode & 0o137) == 0 and owner == "root" and group in ("root", "shadow")
    verdict = Verdict.PASS if ok else Verdict.FAIL
    detail = "기준 충족" if ok else f"mode {oct(mode)} owner {owner} group {group}"
    return [SubCheckResult("7.1.5", verdict, None, f"mode {oct(mode)} {owner}:{group}",
                            "mode<=640, root:(root|shadow)", detail)]


def chk_unowned_files(ex) -> list[SubCheckResult]:
    cmd = (f"timeout {SCAN_TIMEOUT} find / -xdev {EXCLUDE_PATHS} "
           f"\\( -nouser -o -nogroup \\) -print 2>/dev/null | head -n 50")
    res = ex.run(["sh", "-c", cmd], timeout=SCAN_TIMEOUT + 5)
    if not res.ok:
        return [SubCheckResult("7.1.12", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                "조회 실패", "소유자 없는 파일 0개", res.error or "검사 실행 실패")]
    if res.returncode == 124:  # GNU timeout exit code
        return [SubCheckResult("7.1.12", Verdict.REVIEW, ReviewReason.UNSUPPORTED,
                                "검사 시간 초과(일부만 확인)", "소유자 없는 파일 0개",
                                f"{SCAN_TIMEOUT}초 내 전체 파일시스템을 확인하지 못함 — 검사하지 못한 범위는 안전으로 판정하지 않음")]
    found = [l for l in res.stdout.splitlines() if l.strip()]
    if found:
        return [SubCheckResult("7.1.12", Verdict.FAIL, None, f"{len(found)}개 발견(최대 50개 표시)",
                                "소유자 없는 파일 0개", ", ".join(found[:5]))]
    return [SubCheckResult("7.1.12", Verdict.PASS, None, "없음 (검사 범위 내)",
                            "소유자 없는 파일 0개", "기준 충족 (검사 범위: 로컬 마운트, 제외 경로 적용)")]


def chk_world_writable(ex) -> list[SubCheckResult]:
    cmd = (f"timeout {SCAN_TIMEOUT} find / -xdev {EXCLUDE_PATHS} "
           f"\\( -type f -o -type d \\) -perm -0002 -print 2>/dev/null | head -n 50")
    res = ex.run(["sh", "-c", cmd], timeout=SCAN_TIMEOUT + 5)
    if not res.ok:
        return [SubCheckResult("7.1.11", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                "조회 실패", "world-writable 0개 또는 sticky bit 설정", res.error or "검사 실행 실패")]
    if res.returncode == 124:
        return [SubCheckResult("7.1.11", Verdict.REVIEW, ReviewReason.UNSUPPORTED,
                                "검사 시간 초과(일부만 확인)", "world-writable 0개 또는 sticky bit 설정",
                                f"{SCAN_TIMEOUT}초 내 전체 파일시스템을 확인하지 못함 — 검사하지 못한 범위는 안전으로 판정하지 않음")]
    candidates = [l for l in res.stdout.splitlines() if l.strip()]
    violations = []
    for path in candidates[:50]:
        st = stat_line(ex, path)
        if st is None:
            continue
        mode, _, _ = st
        is_dir_res = ex.run(["test", "-d", path])
        is_dir = is_dir_res.ok and is_dir_res.returncode == 0
        if is_dir:
            if (mode & 0o1000) == 0:  # sticky bit 없음
                violations.append(path)
        else:
            violations.append(path)  # world-writable 파일 자체가 위반
    if violations:
        return [SubCheckResult("7.1.11", Verdict.FAIL, None, f"{len(violations)}개 위반",
                                "world-writable 0개 또는 sticky bit 설정", ", ".join(violations[:5]))]
    return [SubCheckResult("7.1.11", Verdict.PASS, None, "위반 없음 (검사 범위 내)",
                            "world-writable 0개 또는 sticky bit 설정", "기준 충족 (검사 범위: 로컬 마운트, 제외 경로 적용)")]
