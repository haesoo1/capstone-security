"""vm_lab/cis-baseline-hash(root 전용 해시 헬퍼)의 실제 쉘 스크립트 보안 동작 검증.

engine/baseline.py의 단위 테스트(MockExecutor 기반)는 "엔진이 헬퍼 출력을 어떻게 해석하는가"만
검증한다. 이 모듈은 그와 별개로 "헬퍼 스크립트 자체가 안전한가"를 실제 bash로 실행해 검증한다
(심볼릭 링크 우회, '..' 경로 조작, 디렉터리/특수파일 거부 등은 문자열만 보는 가짜 실행기로는
재현할 수 없으므로 실제 셸 실행이 필요하다).

- 실제 VM에는 전혀 접속하지 않는다. WSL(Windows의 리눅스 배포판) 또는 다른 real POSIX 환경을
  로컬에서 찾아 그 안의 완전히 격리된 임시 디렉터리에서만 실행한다.
- 실행 가능한 환경이 없으면 스킵한다(CI/다른 PC에 WSL이 없어도 전체 테스트가 깨지지 않도록).
- 허용 목록은 테스트 중 임시 디렉터리 경로로 치환해서 쓴다(원본 스크립트 파일은 수정하지 않음).
"""
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest

SCRIPT_PATH = "vm_lab/cis-baseline-hash"


def _find_runner():
    """실제 셸(심볼릭 링크를 진짜로 만들 수 있는 환경)을 찾는다. 없으면 None."""
    if shutil.which("wsl.exe"):
        try:
            probe = subprocess.run(
                ["wsl.exe", "--", "bash", "-c", "echo ok"],
                capture_output=True, text=True, timeout=15,
            )
            if probe.returncode == 0 and "ok" in probe.stdout:
                return ["wsl.exe", "--"]
        except Exception:  # noqa: BLE001
            pass
    if shutil.which("bash"):
        try:
            probe = subprocess.run(["bash", "-c", "ln -s /tmp /tmp/_lntest_$$"],
                                    capture_output=True, text=True, timeout=5)
            # 심볼릭 링크를 만들 수 있는지까지 확인(Git Bash/MSYS는 보통 실패한다).
            check = subprocess.run(["bash", "-c", "test -L /tmp/_lntest_$$* 2>/dev/null; echo $?"],
                                    capture_output=True, text=True, timeout=5)
            subprocess.run(["bash", "-c", "rm -f /tmp/_lntest_$$*"], capture_output=True, timeout=5)
            if probe.returncode == 0:
                return ["bash"]
        except Exception:  # noqa: BLE001
            pass
    return None


RUNNER = _find_runner()
pytestmark = pytest.mark.skipif(
    RUNNER is None,
    reason="실제 심볼릭 링크를 만들 수 있는 로컬 POSIX 환경(WSL 등)이 없어 스킵",
)


def _run_matrix(_unused=None) -> dict:
    """샌드박스를 만들고 헬퍼 스크립트를 그 안의 허용 목록으로 치환해 전체 시나리오를 실행,
    각 케이스의 (returncode, stdout, stderr)를 돌려준다. 민감 파일 내용은 모두 테스트가 만든
    더미 텍스트이며 실제 시스템 파일을 전혀 건드리지 않는다. 샌드박스는 WSL/리눅스 자체의
    /tmp(네이티브 파일시스템)에 만든다 — /mnt/c/... 윈도우 마운트는 ACL 문제로 쓰기가 막힐 수 있다."""
    driver = textwrap.dedent(f"""
        set -e
        TESTDIR="$(mktemp -d)"
        mkdir -p "$TESTDIR/log" "$TESTDIR/log2" "$TESTDIR/other"
        echo dummy-allowed > "$TESTDIR/allowed_exact.txt"
        echo dummy-inside > "$TESTDIR/log/inside.txt"
        echo dummy-secret > "$TESTDIR/other/secret.txt"
        echo dummy-log2 > "$TESTDIR/log2/not_allowed.txt"
        ln -sf "$TESTDIR/other/secret.txt" "$TESTDIR/log/escape_link.txt"
        mkdir -p "$TESTDIR/log/subdir"
        mkfifo "$TESTDIR/log/a_fifo" 2>/dev/null || true

        cp "$(pwd)/{SCRIPT_PATH}" "$TESTDIR/script_under_test.sh"
        chmod +x "$TESTDIR/script_under_test.sh"
        sed -i "s#\\"/etc/at.allow\\" \\"/etc/at.deny\\" \\"/etc/audit/auditd.conf\\" \\"/etc/cron.allow\\"#\\"$TESTDIR/allowed_exact.txt\\"#" "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/cron.deny" "\\/etc\\/crontab" "\\/etc\\/default\\/ufw" "\\/etc\\/login.defs"/d' "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/logrotate.conf" "\\/etc\\/logrotate.d\\/rsyslog" "\\/etc\\/pam.d\\/common-auth"/d' "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/pam.d\\/common-password" "\\/etc\\/passwd" "\\/etc\\/rsyslog.conf"/d' "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/security\\/faillock.conf" "\\/etc\\/security\\/pwquality.conf"/d' "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/shadow" "\\/etc\\/ssh\\/sshd_config" "\\/etc\\/sysctl.conf" "\\/etc\\/ufw.conf"/d' "$TESTDIR/script_under_test.sh"
        sed -i "s#\\"/etc/rsyslog.d\\" \\"/etc/security/pwquality.conf.d\\" \\"/etc/ssh/sshd_config.d\\"#\\"$TESTDIR/log\\"#" "$TESTDIR/script_under_test.sh"
        sed -i '/"\\/etc\\/sysctl.d" "\\/var\\/log"/d' "$TESTDIR/script_under_test.sh"

        run() {{ bash "$TESTDIR/script_under_test.sh" "$@"; echo "RC=$?"; }}
        echo "::case allowed_exact::"; run "$TESTDIR/allowed_exact.txt" || true
        echo "::case allowed_prefix::"; run "$TESTDIR/log/inside.txt" || true
        echo "::case disallowed::"; run "$TESTDIR/other/secret.txt" || true
        echo "::case dotdot_traversal::"; run "$TESTDIR/log/../other/secret.txt" || true
        echo "::case boundary_log2::"; run "$TESTDIR/log2/not_allowed.txt" || true
        echo "::case symlink_escape::"; run "$TESTDIR/log/escape_link.txt" || true
        echo "::case nonexistent::"; run "$TESTDIR/log/does_not_exist.txt" || true
        echo "::case directory::"; run "$TESTDIR/log/subdir" || true
        echo "::case fifo::"
        set +e
        timeout 10 bash "$TESTDIR/script_under_test.sh" "$TESTDIR/log/a_fifo"
        fifo_rc=$?
        set -e
        echo "RC=$fifo_rc"
        echo "::case arg_tamper::"; run "--help" || true

        rm -rf "$TESTDIR"
    """)
    # wsl.exe에 복잡한 다중행 문자열을 `-c`로 직접 넘기면 내부적으로 재해석되어
    # $(...)/변수 확장이 깨지는 경우가 있다(Windows 쪽 인자 전달 계층 문제로 보임).
    # 그래서 드라이버를 실제 .sh 파일로 써서 "그 파일을 실행"하는 방식으로 우회한다.
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, dir=".",
                                      encoding="utf-8", newline="\n") as f:
        f.write(driver)
        driver_path = Path(f.name)
    try:
        rel_name = driver_path.name
        # stdout/stderr을 하나의 스트림으로 합쳐서 받는다. 따로 캡처해 이어붙이면
        # 버퍼링 순서가 달라 ::case 구분자와 거부 메시지(stderr)가 뒤섞여 잘못 묶인다.
        result = subprocess.run(RUNNER + ["bash", rel_name], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, timeout=60, cwd=".")
    finally:
        driver_path.unlink(missing_ok=True)
    output = result.stdout
    cases = {}
    current = None
    for line in output.splitlines():
        if line.startswith("::case "):
            current = line.replace("::case ", "").replace("::", "")
            cases[current] = {"lines": []}
        elif current is not None:
            cases[current]["lines"].append(line)
    return cases


@pytest.fixture(scope="module")
def matrix():
    # WSL에서 Windows 마운트 경로(/mnt/c/...)는 ACL 문제로 쓰기가 막힐 수 있어(Permission denied),
    # 항상 WSL/리눅스 자체의 네이티브 경로(/tmp 아래 mktemp -d)를 셸 안에서 직접 만들어 쓴다.
    return _run_matrix(None)


def _joined(cases, name):
    return "\n".join(cases.get(name, {}).get("lines", []))


def test_allowed_exact_path_succeeds(matrix):
    out = _joined(matrix, "allowed_exact")
    assert "RC=0" in out
    assert any(len(tok) == 64 for tok in out.split())  # SHA-256 hex 길이


def test_allowed_prefix_path_succeeds(matrix):
    out = _joined(matrix, "allowed_prefix")
    assert "RC=0" in out


def test_disallowed_path_is_denied(matrix):
    out = _joined(matrix, "disallowed")
    assert "RC=1" in out
    assert "거부" in out


def test_dotdot_traversal_is_denied(matrix):
    """'../'로 허용 디렉터리 밖 파일을 가리켜도 readlink -f 정규화 이후 비교되어 거부되어야 한다."""
    out = _joined(matrix, "dotdot_traversal")
    assert "RC=1" in out


def test_boundary_log2_is_not_fooled_by_prefix_match(matrix):
    """/var/log2/x 가 /var/log 접두사로 잘못 통과하지 않는지(경로 경계 버그 회귀 방지)."""
    out = _joined(matrix, "boundary_log2")
    assert "RC=1" in out


def test_symlink_escape_is_denied(matrix):
    """허용 디렉터리 안의 심볼릭 링크가 허용 목록 밖 파일을 가리키면 거부되어야 한다."""
    out = _joined(matrix, "symlink_escape")
    assert "RC=1" in out


def test_nonexistent_file_is_denied(matrix):
    out = _joined(matrix, "nonexistent")
    assert "RC=1" in out


def test_directory_is_denied(matrix):
    out = _joined(matrix, "directory")
    assert "RC=1" in out
    assert "일반 파일이 아님" in out


def test_fifo_is_denied_not_hung(matrix):
    """FIFO를 열려고 영원히 블로킹되지 않고(DoS 방지), 빠르게 거부되어야 한다."""
    out = _joined(matrix, "fifo")
    assert "RC=1" in out


def test_argument_tampering_is_denied(matrix):
    out = _joined(matrix, "arg_tamper")
    assert "RC=1" in out
