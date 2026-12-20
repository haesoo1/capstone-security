"""로그·감사 4개 항목 (SRV-LOG-01~04). CIS 6.2.3.1/.2, 6.2.4.1, 6.3.1.1/.2[L2], 6.2.3.8[Manual]."""
from engine.models import ReviewReason, SubCheckResult, Verdict
from engine.parse_utils import dpkg_installed, systemd_is_active, systemd_is_enabled

LOGFILE_SCAN_TIMEOUT = 30


def chk_rsyslog(ex) -> list[SubCheckResult]:
    installed = dpkg_installed(ex, "rsyslog")
    results = [SubCheckResult("6.2.3.2", Verdict.PASS if installed else Verdict.FAIL, None,
                               "설치됨" if installed else "미설치", "rsyslog 설치됨",
                               "기준 충족" if installed else "rsyslog 패키지가 설치되지 않음")]
    if not installed:
        results.append(SubCheckResult("6.2.3.1", Verdict.FAIL, None, "미설치", "rsyslog.service enabled/active",
                                       "패키지 미설치로 서비스도 비활성"))
        return results
    enabled = systemd_is_enabled(ex, "rsyslog")
    active = systemd_is_active(ex, "rsyslog.service")
    ok = enabled == "enabled" and active == "active"
    results.append(SubCheckResult("6.2.3.1", Verdict.PASS if ok else Verdict.FAIL, None,
                                   f"{enabled}/{active}", "rsyslog.service enabled/active",
                                   "기준 충족" if ok else "rsyslog 서비스가 비활성 상태"))
    return results


def chk_logfile_perm(ex) -> list[SubCheckResult]:
    cmd = (f"timeout {LOGFILE_SCAN_TIMEOUT} find /var/log -type f "
           f"\\( -perm -0037 -o ! \\( -user root -o -user syslog \\) -o ! \\( -group root -o -group adm \\) \\) "
           f"-print 2>/dev/null | head -n 50")
    res = ex.run(["sh", "-c", cmd], timeout=LOGFILE_SCAN_TIMEOUT + 5)
    if not res.ok:
        return [SubCheckResult("6.2.4.1", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                "조회 실패", "로그 파일 권한 기준 충족", res.error or "검사 실행 실패")]
    if res.returncode == 124:
        return [SubCheckResult("6.2.4.1", Verdict.REVIEW, ReviewReason.UNSUPPORTED,
                                "검사 시간 초과(일부만 확인)", "로그 파일 권한 기준 충족",
                                f"{LOGFILE_SCAN_TIMEOUT}초 내 /var/log 전체를 확인하지 못함 — 단순화된 일반 기준(타 other 권한 없음, root/syslog 소유, root/adm 그룹)만 적용하며 "
                                "CIS 원문의 세부 파일명별 예외 분류(wtmp/btmp/*.journal 등)는 반영하지 않음")]
    violations = [l for l in res.stdout.splitlines() if l.strip()]
    if violations:
        return [SubCheckResult("6.2.4.1", Verdict.FAIL, None, f"{len(violations)}개 위반(단순화된 일반 기준)",
                                "로그 파일 권한 기준 충족", ", ".join(violations[:5]))]
    return [SubCheckResult("6.2.4.1", Verdict.PASS, None, "위반 없음(단순화된 일반 기준)",
                            "로그 파일 권한 기준 충족",
                            "기준 충족 — 단, CIS 원문의 파일명별 세부 예외 분류는 적용하지 않은 단순화 버전")]


def chk_auditd(ex) -> list[SubCheckResult]:
    installed = dpkg_installed(ex, "auditd")
    results = [SubCheckResult("6.3.1.1", Verdict.PASS if installed else Verdict.FAIL, None,
                               "설치됨" if installed else "미설치", "auditd 설치됨(Level 2 확장 권고)",
                               "기준 충족" if installed else "auditd 패키지가 설치되지 않음")]
    if not installed:
        results.append(SubCheckResult("6.3.1.2", Verdict.FAIL, None, "미설치",
                                       "auditd.service enabled/active(Level 2 확장 권고)", "패키지 미설치"))
        return results
    enabled = systemd_is_enabled(ex, "auditd")
    active = systemd_is_active(ex, "auditd")
    ok = enabled == "enabled" and active == "active"
    results.append(SubCheckResult("6.3.1.2", Verdict.PASS if ok else Verdict.FAIL, None,
                                   f"{enabled}/{active}", "auditd.service enabled/active(Level 2 확장 권고)",
                                   "기준 충족" if ok else "auditd 서비스가 비활성 상태"))
    return results


def chk_logrotate(ex) -> list[SubCheckResult]:
    res = ex.run(["test", "-f", "/etc/logrotate.conf"])
    exists = res.ok and res.returncode == 0
    if not exists:
        return [SubCheckResult("6.2.3.8", Verdict.FAIL, None, "/etc/logrotate.conf 없음",
                                "logrotate 설정 존재", "logrotate 설정 파일 자체가 없음")]
    return [SubCheckResult("6.2.3.8", Verdict.REVIEW, ReviewReason.MANUAL, "/etc/logrotate.conf 존재",
                            "사이트 정책에 맞는 보존기간·주기",
                            "CIS 원문에서도 Manual 판정 항목 — 파일 존재는 확인했으나 보존기간·주기의 적정성은 관리자가 직접 판단")]
