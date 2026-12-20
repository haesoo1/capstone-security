"""시스템·네트워크 4개 항목 (SRV-NET-01~04). CIS 4.2.1/.4/.8, 3.3.1/3.3.5/3.3.6, 1.5.1, 2.4.1.2/2.4.1.9/2.4.2.1."""
import re

from engine.models import ReviewReason, SubCheckResult, Verdict
from engine.parse_utils import dpkg_installed, stat_line, sysctl_value, systemd_is_active, systemd_is_enabled


def chk_ufw(ex) -> list[SubCheckResult]:
    results = []
    installed = dpkg_installed(ex, "ufw")
    results.append(SubCheckResult("4.2.1", Verdict.PASS if installed else Verdict.FAIL, None,
                                   "설치됨" if installed else "미설치", "ufw 설치됨",
                                   "기준 충족" if installed else "ufw 패키지가 설치되지 않음"))
    if not installed:
        results.append(SubCheckResult("4.2.4", Verdict.FAIL, None, "미설치", "ufw.service enabled/active", "패키지 미설치"))
        results.append(SubCheckResult("4.2.8", Verdict.FAIL, None, "미설치", "기본 정책 deny/deny", "패키지 미설치"))
        return results
    enabled = systemd_is_enabled(ex, "ufw")
    active = systemd_is_active(ex, "ufw.service")
    ok = enabled == "enabled" and active == "active"
    results.append(SubCheckResult("4.2.4", Verdict.PASS if ok else Verdict.FAIL, None,
                                   f"{enabled}/{active}", "ufw.service enabled/active",
                                   "기준 충족" if ok else "ufw 서비스가 비활성 상태"))
    res = ex.run(["ufw", "status", "verbose"])
    if not res.ok or res.returncode != 0:
        # ufw status는 root 권한이 없으면 'ERROR: You need to be root to run this script'를 내며
        # returncode=1을 반환한다(명령 자체는 성공적으로 실행됨=res.ok=True). 권한 부족을 FAIL로
        # 오판정하지 않도록 returncode도 함께 확인한다.
        results.append(SubCheckResult("4.2.8", Verdict.REVIEW, res.error_kind or ReviewReason.PERMISSION_DENIED,
                                       "조회 실패(root/sudo 필요)", "기본 정책 deny/reject",
                                       res.error or res.stderr.strip() or "`ufw status` 실행 실패(root/sudo 필요)"))
    else:
        m = re.search(r"Default:\s*([\w]+)\s*\(incoming\),\s*([\w]+)\s*\(outgoing\)", res.stdout)
        if m and m.group(1) in ("deny", "reject") and m.group(2) in ("deny", "reject"):
            results.append(SubCheckResult("4.2.8", Verdict.PASS, None, m.group(0), "기본 정책 deny/reject", "기준 충족"))
        else:
            results.append(SubCheckResult("4.2.8", Verdict.FAIL, None, res.stdout.strip() or "정책 확인 불가",
                                           "기본 정책 deny/reject", "incoming/outgoing 기본 정책이 허용(accept) 상태이거나 확인 불가"))
    return results


def _sysctl_check(ex, cis_num: str, key: str, expected: str) -> SubCheckResult:
    value = sysctl_value(ex, key)
    if value is None:
        return SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.NOT_APPLICABLE, "조회 불가", expected,
                               f"{key} 커널 파라미터가 없음 (IPv6 비활성 등으로 해당 파라미터 자체가 없을 수 있음)")
    ok = value == expected
    verdict = Verdict.PASS if ok else Verdict.FAIL
    return SubCheckResult(cis_num, verdict, None, f"{key}={value}", f"{key}={expected}",
                           "기준 충족" if ok else "권고값과 다름 (런타임 값 기준, 재부팅 후 유지되려면 /etc/sysctl.d/ 설정 파일도 필요)")


def chk_ip_forward_icmp(ex) -> list[SubCheckResult]:
    return [
        _sysctl_check(ex, "3.3.1", "net.ipv4.ip_forward", "0"),
        _sysctl_check(ex, "3.3.5", "net.ipv4.conf.all.accept_redirects", "0"),
        _sysctl_check(ex, "3.3.6", "net.ipv4.conf.all.secure_redirects", "0"),
    ]


def chk_aslr(ex) -> list[SubCheckResult]:
    return [_sysctl_check(ex, "1.5.1", "kernel.randomize_va_space", "2")]


def _allow_deny_file_ok(ex, path: str, allowed_groups: set[str]) -> tuple[bool, str]:
    res = ex.run(["test", "-e", path])
    if not (res.ok and res.returncode == 0):
        return True, f"{path} 없음(허용)"
    st = stat_line(ex, path)
    if st is None:
        return False, f"{path} stat 실패"
    mode, owner, group = st
    ok = (mode & 0o037) == 0 and owner == "root" and group in allowed_groups
    return ok, f"{path} mode {oct(mode)} {owner}:{group}"


def chk_cron_at_access(ex) -> list[SubCheckResult]:
    results = []
    st = stat_line(ex, "/etc/crontab")
    if st is None:
        results.append(SubCheckResult("2.4.1.2", Verdict.REVIEW, ReviewReason.NOT_APPLICABLE, "조회 불가",
                                       "mode 600, root:root", "/etc/crontab 없음 (cron 미설치 가능)"))
    else:
        mode, owner, group = st
        ok = (mode & 0o177) == 0 and owner == "root" and group == "root"
        results.append(SubCheckResult("2.4.1.2", Verdict.PASS if ok else Verdict.FAIL, None,
                                       f"mode {oct(mode)} {owner}:{group}", "mode 600, root:root",
                                       "기준 충족" if ok else "crontab 권한이 과도함"))

    ok1, d1 = _allow_deny_file_ok(ex, "/etc/cron.allow", {"root", "crontab"})
    ok2, d2 = _allow_deny_file_ok(ex, "/etc/cron.deny", {"root", "crontab"})
    ok = ok1 and ok2
    results.append(SubCheckResult("2.4.1.9", Verdict.PASS if ok else Verdict.FAIL, None, f"{d1}; {d2}",
                                   "cron.allow/cron.deny mode<=640, root 소유, root 또는 crontab 그룹",
                                   "기준 충족" if ok else "cron.allow/deny 권한 또는 소유자 불일치"))

    ok3, d3 = _allow_deny_file_ok(ex, "/etc/at.allow", {"root", "daemon"})
    ok4, d4 = _allow_deny_file_ok(ex, "/etc/at.deny", {"root", "daemon"})
    ok_at = ok3 and ok4
    results.append(SubCheckResult("2.4.2.1", Verdict.PASS if ok_at else Verdict.FAIL, None, f"{d3}; {d4}",
                                   "at.allow/at.deny mode<=640, root 소유, root 또는 daemon 그룹",
                                   "기준 충족" if ok_at else "at.allow/deny 권한 또는 소유자 불일치"))
    return results
