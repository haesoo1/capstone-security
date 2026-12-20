"""불필요한 서비스 3개 항목 (SRV-SVC-01~03). CIS 2.2.4/2.2.2, 2.1.6/2.1.9/2.1.14, 1.7.1[L2]/2.1.20[L2]."""
from engine.models import ReviewReason, SubCheckResult, Verdict
from engine.parse_utils import dpkg_installed, systemd_is_active, systemd_is_enabled


def chk_plaintext_clients(ex) -> list[SubCheckResult]:
    results = []
    for cis_num, pkg in [("2.2.4", "telnet"), ("2.2.2", "rsh-client")]:
        installed = dpkg_installed(ex, pkg)
        verdict = Verdict.FAIL if installed else Verdict.PASS
        results.append(SubCheckResult(cis_num, verdict, None,
                                       f"{pkg} {'설치됨' if installed else '미설치'}",
                                       f"{pkg} 미설치", "기준 충족" if not installed else f"{pkg} 패키지 설치됨"))
    return results


def _service_status(ex, cis_num: str, pkg: str, unit: str) -> SubCheckResult:
    if not dpkg_installed(ex, pkg):
        return SubCheckResult(cis_num, Verdict.PASS, None, f"{pkg} 미설치", f"{pkg} 미설치 또는 서비스 비활성",
                               "기준 충족 (패키지 미설치)")
    enabled = systemd_is_enabled(ex, unit)
    active = systemd_is_active(ex, unit)
    if enabled != "enabled" and active != "active":
        return SubCheckResult(cis_num, Verdict.PASS, None, f"{pkg} 설치됨, {unit} {enabled}/{active}",
                               f"{pkg} 미설치 또는 서비스 비활성", "패키지는 설치되어 있으나 서비스가 비활성(의존성 유지 목적 가능)")
    return SubCheckResult(cis_num, Verdict.FAIL, None, f"{pkg} 설치됨, {unit} {enabled}/{active}",
                           f"{pkg} 미설치 또는 서비스 비활성", "서비스가 설치 및 활성 상태")


def chk_unapproved_server_services(ex) -> list[SubCheckResult]:
    return [
        _service_status(ex, "2.1.6", "vsftpd", "vsftpd.service"),
        _service_status(ex, "2.1.9", "nfs-kernel-server", "nfs-server.service"),
        _service_status(ex, "2.1.14", "samba", "smbd.service"),
    ]


def chk_gui_packages(ex) -> list[SubCheckResult]:
    results = []
    for cis_num, pkg in [("1.7.1", "gdm3"), ("2.1.20", "xserver-common")]:
        installed = dpkg_installed(ex, pkg)
        verdict = Verdict.FAIL if installed else Verdict.PASS
        results.append(SubCheckResult(cis_num, verdict, None,
                                       f"{pkg} {'설치됨' if installed else '미설치'}",
                                       f"{pkg} 미설치 (Level 2 - Server 확장 권고)",
                                       "기준 충족" if not installed else f"{pkg} 설치됨 (GUI 승인 정책이 있다면 NOT_APPLICABLE로 재분류 검토)"))
    return results
