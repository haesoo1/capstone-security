"""SSH 설정 5개 항목 (SRV-SSH-01~05). CIS 5.1.20, 5.1.19, 5.1.16, 5.1.7, 5.1.1.
유효 설정 조회에는 `sshd -T`를 사용한다 (Include/Match 반영, 단순 grep 미사용)."""
from engine.models import ReviewReason, SubCheckResult, Verdict
from engine.parse_utils import sshd_effective_config, stat_line


def _sshd_cfg_or_review(ex, cis_num: str, expected: str):
    cfg = sshd_effective_config(ex)
    if not cfg:
        return None, [SubCheckResult(cis_num, Verdict.REVIEW, ReviewReason.PERMISSION_DENIED,
                                      "조회 실패", expected, "`sshd -T` 실행 실패 (root/sudo 필요 또는 sshd 미설치)")]
    return cfg, None


def chk_ssh_permit_root_login(ex) -> list[SubCheckResult]:
    cfg, err = _sshd_cfg_or_review(ex, "5.1.20", "permitrootlogin no")
    if err:
        return err
    value = cfg.get("permitrootlogin", "")
    ok = value == "no"
    verdict = Verdict.PASS if ok else Verdict.FAIL
    return [SubCheckResult("5.1.20", verdict, None, f"permitrootlogin {value}", "permitrootlogin no",
                            "기준 충족" if ok else "root 원격 로그인이 허용됨")]


def chk_ssh_permit_empty_passwords(ex) -> list[SubCheckResult]:
    cfg, err = _sshd_cfg_or_review(ex, "5.1.19", "permitemptypasswords no")
    if err:
        return err
    value = cfg.get("permitemptypasswords", "")
    ok = value == "no"
    verdict = Verdict.PASS if ok else Verdict.FAIL
    return [SubCheckResult("5.1.19", verdict, None, f"permitemptypasswords {value}",
                            "permitemptypasswords no", "기준 충족" if ok else "빈 패스워드 로그인이 허용됨")]


def chk_ssh_max_auth_tries(ex) -> list[SubCheckResult]:
    cfg, err = _sshd_cfg_or_review(ex, "5.1.16", "maxauthtries <= 4")
    if err:
        return err
    value = cfg.get("maxauthtries", "")
    try:
        n = int(value)
    except ValueError:
        return [SubCheckResult("5.1.16", Verdict.REVIEW, ReviewReason.ERROR, f"maxauthtries {value}",
                                "maxauthtries <= 4", "값을 정수로 해석할 수 없음")]
    ok = 0 < n <= 4
    verdict = Verdict.PASS if ok else Verdict.FAIL
    return [SubCheckResult("5.1.16", verdict, None, f"maxauthtries {n}", "maxauthtries <= 4",
                            "기준 충족" if ok else "인증 시도 허용 횟수가 4 초과")]


def chk_ssh_client_alive(ex) -> list[SubCheckResult]:
    cfg, err = _sshd_cfg_or_review(ex, "5.1.7", "clientaliveinterval>0, clientalivecountmax>0")
    if err:
        return err
    try:
        interval = int(cfg.get("clientaliveinterval", "0"))
        countmax = int(cfg.get("clientalivecountmax", "0"))
    except ValueError:
        return [SubCheckResult("5.1.7", Verdict.REVIEW, ReviewReason.ERROR, "값 파싱 실패",
                                "clientaliveinterval>0, clientalivecountmax>0", "정수로 해석할 수 없음")]
    ok = interval > 0 and countmax > 0
    verdict = Verdict.PASS if ok else Verdict.FAIL
    current = f"clientaliveinterval {interval}, clientalivecountmax {countmax}"
    return [SubCheckResult("5.1.7", verdict, None, current,
                            "clientaliveinterval>0, clientalivecountmax>0",
                            "기준 충족" if ok else "유휴 세션 자동 종료가 비활성화됨(기본값 interval=0)")]


def chk_sshd_config_perm(ex) -> list[SubCheckResult]:
    st = stat_line(ex, "/etc/ssh/sshd_config")
    if st is None:
        return [SubCheckResult("5.1.1", Verdict.REVIEW, ReviewReason.ERROR, "조회 실패",
                                "mode<=600, root:root", "stat 실행 실패")]
    mode, owner, group = st
    ok = (mode & 0o177) == 0 and owner == "root" and group == "root"
    verdict = Verdict.PASS if ok else Verdict.FAIL
    detail = "기준 충족" if ok else f"mode {oct(mode)} owner {owner} group {group}"
    # sshd_config.d/*.conf 추가 확인 (존재 시)
    res = ex.run(["sh", "-c", "ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null"])
    extra_bad = []
    if res.ok and res.returncode == 0:
        for path in res.stdout.split():
            st2 = stat_line(ex, path)
            if st2 and ((st2[0] & 0o177) != 0 or st2[1] != "root" or st2[2] != "root"):
                extra_bad.append(path)
    if extra_bad:
        verdict = Verdict.FAIL
        detail += f"; 추가 설정 파일 권한 위반: {', '.join(extra_bad)}"
    return [SubCheckResult("5.1.1", verdict, None, f"mode {oct(mode)} {owner}:{group}",
                            "mode<=600, root:root", detail)]
