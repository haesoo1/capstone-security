"""체크 함수 단위 테스트. 모두 MockExecutor(가상 데이터)로 실행하며, 실제 서버 값이 아니다."""
from engine.checks import account, file_perm, logging_audit, network, service, ssh
from engine.models import ReviewReason, Verdict
from tests.mock_executor import MockExecutor, denied, ok


# ---- account ----

def test_password_max_days_pass():
    ex = MockExecutor([("login.defs", ok("PASS_MAX_DAYS 365\n"))])
    res = account.chk_password_max_days(ex)
    assert res[0].verdict == Verdict.PASS


def test_password_max_days_fail_default_99999():
    ex = MockExecutor([("login.defs", ok("PASS_MAX_DAYS 99999\n"))])
    res = account.chk_password_max_days(ex)
    assert res[0].verdict == Verdict.FAIL


def test_password_quality_fail_short_minlen():
    ex = MockExecutor([("pwquality", ok("minlen = 8\n"))])
    res = account.chk_password_quality(ex)
    length_check = [r for r in res if r.cis_num == "5.3.3.2.2"][0]
    complexity_check = [r for r in res if r.cis_num == "5.3.3.2.3"][0]
    assert length_check.verdict == Verdict.FAIL
    assert complexity_check.verdict == Verdict.REVIEW
    assert complexity_check.review_reason == ReviewReason.MANUAL


def test_faillock_pass():
    ex = MockExecutor([("faillock.conf", ok("deny = 5\nunlock_time = 900\n"))])
    res = account.chk_faillock(ex)
    assert all(r.verdict == Verdict.PASS for r in res)


def test_empty_password_detected():
    shadow = "root:$6$abc:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n"
    ex = MockExecutor([("shadow", ok(shadow)), ("nullok", ok("", returncode=1))])
    res = account.chk_empty_password(ex)
    shadow_check = [r for r in res if r.cis_num == "7.2.2"][0]
    assert shadow_check.verdict == Verdict.FAIL
    assert "guest" in shadow_check.current_value


def test_empty_password_permission_denied_is_review_not_pass():
    ex = MockExecutor([], default=denied())
    res = account.chk_empty_password(ex)
    shadow_check = [r for r in res if r.cis_num == "7.2.2"][0]
    assert shadow_check.verdict == Verdict.REVIEW
    assert shadow_check.review_reason == ReviewReason.PERMISSION_DENIED


def test_uid_zero_fail_extra_account():
    passwd = "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/home/b:/bin/bash\n"
    ex = MockExecutor([("passwd", ok(passwd))])
    res = account.chk_uid_zero(ex)
    assert res[0].verdict == Verdict.FAIL


# ---- file_perm ----

def test_etc_passwd_perm_pass():
    ex = MockExecutor([("stat", ok("0644 root root\n"))])
    res = file_perm.chk_etc_passwd_perm(ex)
    assert res[0].verdict == Verdict.PASS


def test_etc_shadow_perm_fail_world_readable():
    ex = MockExecutor([("stat", ok("0644 root shadow\n"))])
    res = file_perm.chk_etc_shadow_perm(ex)
    assert res[0].verdict == Verdict.FAIL


def test_unowned_files_timeout_is_review_not_pass():
    ex = MockExecutor([("find", ok("", returncode=124))])
    res = file_perm.chk_unowned_files(ex)
    assert res[0].verdict == Verdict.REVIEW
    assert res[0].review_reason == ReviewReason.UNSUPPORTED


# ---- ssh ----

def test_ssh_permit_root_login_pass():
    ex = MockExecutor([("sshd -T", ok("permitrootlogin no\nmaxauthtries 4\n"))])
    res = ssh.chk_ssh_permit_root_login(ex)
    assert res[0].verdict == Verdict.PASS


def test_ssh_permit_root_login_fail():
    ex = MockExecutor([("sshd -T", ok("permitrootlogin yes\n"))])
    res = ssh.chk_ssh_permit_root_login(ex)
    assert res[0].verdict == Verdict.FAIL


def test_ssh_client_alive_fail_default():
    ex = MockExecutor([("sshd -T", ok("clientaliveinterval 0\nclientalivecountmax 3\n"))])
    res = ssh.chk_ssh_client_alive(ex)
    assert res[0].verdict == Verdict.FAIL


def test_ssh_config_requires_sudo_review():
    ex = MockExecutor([], default=denied())
    res = ssh.chk_ssh_permit_root_login(ex)
    assert res[0].verdict == Verdict.REVIEW
    assert res[0].review_reason == ReviewReason.PERMISSION_DENIED


# ---- service ----

def test_plaintext_clients_fail_when_installed():
    ex = MockExecutor([("telnet", ok(returncode=0)), ("rsh-client", ok(returncode=1))])
    res = service.chk_plaintext_clients(ex)
    telnet_check = [r for r in res if r.cis_num == "2.2.4"][0]
    rsh_check = [r for r in res if r.cis_num == "2.2.2"][0]
    assert telnet_check.verdict == Verdict.FAIL
    assert rsh_check.verdict == Verdict.PASS


def test_gui_packages_extended_scope_fail():
    ex = MockExecutor([("gdm3", ok(returncode=0)), ("xserver-common", ok(returncode=1))])
    res = service.chk_gui_packages(ex)
    gdm_check = [r for r in res if r.cis_num == "1.7.1"][0]
    assert gdm_check.verdict == Verdict.FAIL


# ---- logging_audit ----

def test_rsyslog_fail_not_installed():
    ex = MockExecutor([("dpkg-query", ok(returncode=1))])
    res = logging_audit.chk_rsyslog(ex)
    assert res[0].verdict == Verdict.FAIL


def test_logrotate_manual_review():
    ex = MockExecutor([("test -f", ok(returncode=0))])
    res = logging_audit.chk_logrotate(ex)
    assert res[0].verdict == Verdict.REVIEW
    assert res[0].review_reason == ReviewReason.MANUAL


# ---- network ----

def test_aslr_pass():
    ex = MockExecutor([("sysctl -n kernel.randomize_va_space", ok("2\n"))])
    res = network.chk_aslr(ex)
    assert res[0].verdict == Verdict.PASS


def test_aslr_fail():
    ex = MockExecutor([("sysctl -n kernel.randomize_va_space", ok("0\n"))])
    res = network.chk_aslr(ex)
    assert res[0].verdict == Verdict.FAIL


def test_ufw_default_deny_pass():
    ex = MockExecutor([
        ("dpkg-query", ok(returncode=0)),
        ("is-enabled", ok("enabled\n")),
        ("is-active", ok("active\n")),
        ("ufw status verbose", ok("Status: active\nDefault: deny (incoming), deny (outgoing), disabled (routed)\n")),
    ])
    res = network.chk_ufw(ex)
    policy_check = [r for r in res if r.cis_num == "4.2.8"][0]
    assert policy_check.verdict == Verdict.PASS


def test_ufw_status_permission_denied_is_review_not_fail():
    """회귀 테스트: 실제 VM에서 `ufw status`를 일반 계정으로 실행하면
    'ERROR: You need to be root to run this script'를 내며 returncode=1을 반환하지만
    res.ok는 True(명령 실행 자체는 성공)이다. 과거 코드는 res.ok만 보고 else 분기로 빠져
    권한 부족을 FAIL(정책 미확인=accept 취급)로 오판정했다 — 이는 거짓 FAIL(또는 반대 방향의
    거짓 PASS 위험)이므로 REVIEW/PERMISSION_DENIED로 처리되어야 한다."""
    ex = MockExecutor([
        ("dpkg-query", ok(returncode=0)),
        ("is-enabled", ok("enabled\n")),
        ("is-active", ok("active\n")),
        ("ufw status verbose", ok(stdout="", stderr="ERROR: You need to be root to run this script", returncode=1)),
    ])
    res = network.chk_ufw(ex)
    policy_check = [r for r in res if r.cis_num == "4.2.8"][0]
    assert policy_check.verdict == Verdict.REVIEW
    assert policy_check.review_reason == ReviewReason.PERMISSION_DENIED
