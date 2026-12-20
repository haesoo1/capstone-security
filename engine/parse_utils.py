"""체크 함수들이 공통으로 쓰는 파싱 유틸."""
import re

from engine.models import ExecResult


def stat_line(ex, path: str):
    """`stat -Lc '%#a %U %G' <path>` 실행 후 (mode:int, owner:str, group:str) 반환.
    실패 시 None.
    """
    res = ex.run(["stat", "-Lc", "%#a %U %G", "--", path])
    if not res.ok or res.returncode != 0:
        return None
    line = res.stdout.strip()
    m = re.match(r"^(0?[0-7]+)\s+(\S+)\s+(\S+)$", line)
    if not m:
        return None
    mode = int(m.group(1), 8)
    return mode, m.group(2), m.group(3)


def mode_excess(mode: int, allowed_mask: int) -> bool:
    """mode에 allowed_mask 밖의 비트가 하나라도 켜져 있으면 True (초과 권한)."""
    return (mode & ~allowed_mask) != 0


def dpkg_installed(ex, package: str) -> bool:
    res = ex.run(["dpkg-query", "-s", package])
    return res.ok and res.returncode == 0


def systemd_is_enabled(ex, unit: str) -> str:
    res = ex.run(["systemctl", "is-enabled", unit])
    return res.stdout.strip() if res.ok else ""


def systemd_is_active(ex, unit: str) -> str:
    res = ex.run(["systemctl", "is-active", unit])
    return res.stdout.strip() if res.ok else ""


def sshd_effective_config(ex) -> dict:
    """`sshd -T`로 Include/Match 반영된 유효 설정을 파싱한다 (CIS 권고 방식, 단순 grep 미사용).
    root로 직접 실행이 안 되면(일반 계정), `sudo -n /usr/sbin/sshd -T`로 한 번 더 시도한다.
    이 명령 하나만 허용하는 최소 권한 sudoers 규칙(NOPASSWD, 해당 명령 한정)을 전제로 하며,
    sudo 쪽도 실패하면(규칙 미설정 등) 빈 dict를 반환해 상위에서 REVIEW/PERMISSION_DENIED로 처리되게 한다."""
    res = ex.run(["sshd", "-T"])
    if not res.ok or res.returncode != 0:
        res = ex.run(["sudo", "-n", "/usr/sbin/sshd", "-T"])
    if not res.ok or res.returncode != 0:
        return {}
    out = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out[parts[0].lower()] = parts[1]
        elif len(parts) == 1:
            out[parts[0].lower()] = ""
    return out


def sysctl_value(ex, key: str) -> str | None:
    res = ex.run(["sysctl", "-n", key])
    if not res.ok or res.returncode != 0:
        return None
    return res.stdout.strip()
