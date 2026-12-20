"""계정·패스워드 5개 항목 (SRV-ACC-01~05). CIS 5.4.1.1, 5.3.3.2.2/.3, 5.3.3.1.1/.2, 7.2.2, 5.3.3.4.1, 5.4.2.1."""
import re

from engine.models import ReviewReason, SubCheckResult, Verdict


def chk_password_max_days(ex) -> list[SubCheckResult]:
    res = ex.read_file("/etc/login.defs")
    if not res.ok:
        return [SubCheckResult("5.4.1.1", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                "조회 실패", "PASS_MAX_DAYS <= 365", res.error or "파일을 읽을 수 없음")]
    m = re.search(r"(?m)^\s*PASS_MAX_DAYS\s+(\d+)", res.stdout)
    if not m:
        return [SubCheckResult("5.4.1.1", Verdict.REVIEW, ReviewReason.MANUAL,
                                "PASS_MAX_DAYS 미설정", "PASS_MAX_DAYS <= 365",
                                "/etc/login.defs에 PASS_MAX_DAYS가 명시되지 않음 (기본값 99999로 간주되어 사실상 취약)")]
    days = int(m.group(1))
    if 0 < days <= 365:
        return [SubCheckResult("5.4.1.1", Verdict.PASS, None, f"PASS_MAX_DAYS {days}",
                                "PASS_MAX_DAYS <= 365", "기준 충족")]
    return [SubCheckResult("5.4.1.1", Verdict.FAIL, None, f"PASS_MAX_DAYS {days}",
                            "PASS_MAX_DAYS <= 365", "최대 사용 기간이 365일을 초과하거나 0 이하(무제한)")]


def chk_password_quality(ex) -> list[SubCheckResult]:
    results = []
    # 5.3.3.2.2 최소 길이 (Automated)
    res = ex.run(["sh", "-c", "cat /etc/security/pwquality.conf 2>/dev/null; "
                               "cat /etc/security/pwquality.conf.d/*.conf 2>/dev/null"])
    if not res.ok:
        results.append(SubCheckResult("5.3.3.2.2", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                       "조회 실패", "minlen >= 14", res.error or "설정 조회 불가"))
    else:
        minlens = [int(v) for v in re.findall(r"(?m)^\s*minlen\s*=\s*(\d+)", res.stdout)]
        if not minlens:
            results.append(SubCheckResult("5.3.3.2.2", Verdict.FAIL, None, "minlen 미설정(기본값 8)",
                                           "minlen >= 14", "minlen이 설정되지 않음"))
        else:
            last = minlens[-1]  # CIS: 나중에 읽힌 파일이 우선
            if last >= 14:
                results.append(SubCheckResult("5.3.3.2.2", Verdict.PASS, None, f"minlen {last}",
                                               "minlen >= 14", "기준 충족"))
            else:
                results.append(SubCheckResult("5.3.3.2.2", Verdict.FAIL, None, f"minlen {last}",
                                               "minlen >= 14", "최소 길이가 14 미만"))
    # 5.3.3.2.3 복잡도 (CIS 원문도 Manual) — 값 존재 여부만 참고 정보로 조회, 자동 PASS/FAIL 하지 않음
    results.append(SubCheckResult("5.3.3.2.3", Verdict.REVIEW, ReviewReason.MANUAL,
                                   "조직 정책 의존", "minclass/dcredit 등 사이트 정책에 맞게 설정",
                                   "CIS 원문에서도 Manual 판정 항목 — 복잡도 규칙은 조직 정책에 따라 관리자가 직접 확인"))
    return results


def chk_faillock(ex) -> list[SubCheckResult]:
    res = ex.read_file("/etc/security/faillock.conf")
    if not res.ok:
        return [
            SubCheckResult("5.3.3.1.1", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                            "조회 실패", "deny <= 5", res.error or "파일을 읽을 수 없음"),
            SubCheckResult("5.3.3.1.2", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                            "조회 실패", "unlock_time 설정됨", res.error or "파일을 읽을 수 없음"),
        ]
    results = []
    m = re.search(r"(?m)^\s*deny\s*=\s*(\d+)", res.stdout)
    if m and 0 < int(m.group(1)) <= 5:
        results.append(SubCheckResult("5.3.3.1.1", Verdict.PASS, None, f"deny {m.group(1)}", "deny <= 5", "기준 충족"))
    elif m:
        results.append(SubCheckResult("5.3.3.1.1", Verdict.FAIL, None, f"deny {m.group(1)}", "deny <= 5",
                                       "실패 허용 횟수가 5 초과 또는 0"))
    else:
        results.append(SubCheckResult("5.3.3.1.1", Verdict.FAIL, None, "deny 미설정", "deny <= 5",
                                       "faillock.conf에 deny가 설정되지 않음"))
    m2 = re.search(r"(?m)^\s*unlock_time\s*=\s*(\d+)", res.stdout)
    if m2:
        results.append(SubCheckResult("5.3.3.1.2", Verdict.PASS, None, f"unlock_time {m2.group(1)}",
                                       "unlock_time 설정됨", "기준 충족"))
    else:
        results.append(SubCheckResult("5.3.3.1.2", Verdict.FAIL, None, "unlock_time 미설정",
                                       "unlock_time 설정됨", "계정 잠금 해제 시간이 설정되지 않음"))
    return results


def chk_empty_password(ex) -> list[SubCheckResult]:
    results = []
    res = ex.read_file("/etc/shadow")
    if not res.ok:
        results.append(SubCheckResult("7.2.2", Verdict.REVIEW, res.error_kind or ReviewReason.PERMISSION_DENIED,
                                       "조회 실패", "빈 패스워드 필드 0개",
                                       res.error or "/etc/shadow 읽기 권한 필요(root/sudo)"))
    else:
        empties = []
        for line in res.stdout.splitlines():
            fields = line.split(":")
            if len(fields) > 1 and fields[1] == "":
                empties.append(fields[0])
        if empties:
            results.append(SubCheckResult("7.2.2", Verdict.FAIL, None, f"빈 패스워드 계정: {', '.join(empties)}",
                                           "빈 패스워드 필드 0개", "빈 패스워드 계정 존재"))
        else:
            results.append(SubCheckResult("7.2.2", Verdict.PASS, None, "빈 패스워드 계정 없음",
                                           "빈 패스워드 필드 0개", "기준 충족"))

    res2 = ex.run(["sh", "-c",
                   "grep -H nullok /etc/pam.d/common-password /etc/pam.d/common-auth "
                   "/etc/pam.d/common-account /etc/pam.d/common-session* 2>/dev/null"])
    if not res2.ok:
        results.append(SubCheckResult("5.3.3.4.1", Verdict.REVIEW, res2.error_kind or ReviewReason.ERROR,
                                       "조회 실패", "nullok 옵션 없음", res2.error or "PAM 설정 조회 불가"))
    elif res2.returncode == 0 and res2.stdout.strip():
        results.append(SubCheckResult("5.3.3.4.1", Verdict.FAIL, None, "nullok 발견", "nullok 옵션 없음",
                                       res2.stdout.strip()))
    else:
        results.append(SubCheckResult("5.3.3.4.1", Verdict.PASS, None, "nullok 없음", "nullok 옵션 없음", "기준 충족"))
    return results


def chk_uid_zero(ex) -> list[SubCheckResult]:
    res = ex.read_file("/etc/passwd")
    if not res.ok:
        return [SubCheckResult("5.4.2.1", Verdict.REVIEW, res.error_kind or ReviewReason.ERROR,
                                "조회 실패", "UID 0은 root뿐", res.error or "/etc/passwd 읽기 실패")]
    uid0_users = [line.split(":")[0] for line in res.stdout.splitlines()
                  if len(line.split(":")) > 2 and line.split(":")[2] == "0"]
    if uid0_users == ["root"]:
        return [SubCheckResult("5.4.2.1", Verdict.PASS, None, "root", "UID 0은 root뿐", "기준 충족")]
    return [SubCheckResult("5.4.2.1", Verdict.FAIL, None, ", ".join(uid0_users), "UID 0은 root뿐",
                            "root 이외의 UID 0 계정 존재 또는 root 누락")]
