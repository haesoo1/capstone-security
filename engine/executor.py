"""명령 실행기. 로컬(subprocess)과 원격(SSH, STEP 6에서 구현)이 같은 인터페이스를 쓴다.

- 조회 전용 명령만 실행한다. shell=True를 쓰지 않고 인자 리스트로만 호출해 명령 인젝션을 막는다.
- 호출자는 반드시 고정 문자열 명령 이름 + 검증된 인자만 넘긴다 (engine/checks/*.py 참고).
- Windows에서 리눅스 전용 명령을 실행하지 않도록 플랫폼을 확인한다.
"""
import platform
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from engine.models import ExecResult, ReviewReason

DEFAULT_TIMEOUT = 10


class CommandExecutor(ABC):
    @abstractmethod
    def run(self, args: list[str], timeout: int = DEFAULT_TIMEOUT) -> ExecResult:
        ...

    def read_file(self, path: str, timeout: int = DEFAULT_TIMEOUT) -> ExecResult:
        return self.run(["cat", "--", path], timeout=timeout)


class LocalLinuxExecutor(CommandExecutor):
    """로컬 Linux(또는 WSL 내부)에서 직접 subprocess로 실행."""

    def __init__(self):
        if platform.system() == "Windows":
            raise RuntimeError(
                "LocalLinuxExecutor는 Linux 환경에서만 사용한다. "
                "Windows에서는 WSL 내부(wsl.exe -d <distro> -- <cmd>) 또는 SSH 원격 실행기를 사용할 것."
            )

    def run(self, args: list[str], timeout: int = DEFAULT_TIMEOUT) -> ExecResult:
        try:
            proc = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return ExecResult(
                ok=True,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        except subprocess.TimeoutExpired:
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"명령 실행 타임아웃({timeout}s): {' '.join(args)}",
                error_kind=ReviewReason.ERROR,
            )
        except FileNotFoundError as e:
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"명령을 찾을 수 없음: {e}",
                error_kind=ReviewReason.UNSUPPORTED,
            )
        except PermissionError as e:
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"권한 부족: {e}",
                error_kind=ReviewReason.PERMISSION_DENIED,
            )
        except Exception as e:  # noqa: BLE001 - 진단 엔진은 항상 결과를 리턴해야 하므로 포괄 처리
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"예상치 못한 오류: {e}",
                error_kind=ReviewReason.ERROR,
            )


class WslExecutor(CommandExecutor):
    """Windows 개발 PC에서 WSL 배포판 내부 명령을 실행 (엔진 동작 확인용 보조 수단).
    실제 CIS 판정에는 쓰지 않으며, WSL은 20.04 Benchmark 대상이 아님(PROJECT_PLAN_REVISED.md 참고).
    """

    def __init__(self, distro: str):
        self.distro = distro

    def run(self, args: list[str], timeout: int = DEFAULT_TIMEOUT) -> ExecResult:
        full_args = ["wsl.exe", "-d", self.distro, "--"] + args
        try:
            proc = subprocess.run(
                full_args, shell=False, capture_output=True, text=True, timeout=timeout,
            )
            return ExecResult(ok=True, returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        except subprocess.TimeoutExpired:
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"명령 실행 타임아웃({timeout}s): {' '.join(args)}",
                error_kind=ReviewReason.ERROR,
            )
        except Exception as e:  # noqa: BLE001
            return ExecResult(
                ok=False, returncode=None, stdout="", stderr="",
                error=f"예상치 못한 오류: {e}",
                error_kind=ReviewReason.ERROR,
            )


KNOWN_HOSTS_PATH = Path(__file__).resolve().parent.parent / "vm_lab" / "ssh" / "known_hosts"


class SSHExecutor(CommandExecutor):
    """등록된 서버에 SSH 키 인증으로 접속해 조회 전용 명령을 실행한다 (원격 진단, STEP 6).
    호스트 키는 TOFU(최초 접속 시 신뢰 후 vm_lab/ssh/known_hosts에 저장)로 검증하며,
    이후 접속에서 키가 바뀌면 거부한다 (임의의 호스트 키를 무조건 신뢰하지 않음).
    개인키 '내용'은 코드/DB에 저장하지 않고 로컬 파일 경로만 사용한다.
    """

    def __init__(self, host: str, username: str, key_path: str, port: int = 22):
        self.host = host
        self.username = username
        self.key_path = key_path
        self.port = port
        self._client = None

    def _connect(self):
        import paramiko

        KNOWN_HOSTS_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not KNOWN_HOSTS_PATH.exists():
            KNOWN_HOSTS_PATH.touch()

        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.load_host_keys(str(KNOWN_HOSTS_PATH))
        # RejectPolicy가 기본: known_hosts에 없는 새 호스트는 거부된다.
        # 최초 등록 시에만 TOFU로 추가하고 싶다면 register_new_host()를 먼저 호출할 것.
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.connect(
            hostname=self.host, port=self.port, username=self.username,
            key_filename=self.key_path, timeout=10, banner_timeout=10, auth_timeout=10,
        )
        return client

    @staticmethod
    def register_new_host(host: str, port: int = 22) -> str:
        """최초 등록 시 호스트 키를 TOFU(Trust On First Use)로 가져와 known_hosts에 저장한다.
        반환값은 SHA256 fingerprint 문자열 — 관리자가 눈으로 한 번 확인하도록 로그/화면에 표시한다."""
        import base64
        import hashlib

        import paramiko

        KNOWN_HOSTS_PATH.parent.mkdir(parents=True, exist_ok=True)

        transport = paramiko.Transport((host, port))
        try:
            transport.start_client(timeout=10)
            key = transport.get_remote_server_key()
        finally:
            transport.close()

        host_keys = paramiko.HostKeys()
        if KNOWN_HOSTS_PATH.exists():
            host_keys.load(str(KNOWN_HOSTS_PATH))
        host_keys.add(host, key.get_name(), key)
        host_keys.save(str(KNOWN_HOSTS_PATH))

        digest = hashlib.sha256(key.asbytes()).digest()
        fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        return fingerprint

    def run(self, args: list[str], timeout: int = DEFAULT_TIMEOUT) -> ExecResult:
        try:
            if self._client is None:
                self._client = self._connect()
            # args는 로컬 실행기와 동일하게 리스트로 받되, SSH는 명령줄 문자열이 필요하므로
            # 최소한의 안전한 결합만 수행한다 (각 인자는 체크 함수 안에서 고정 문자열/검증된 값만 넘어옴).
            cmd = " ".join(_shell_quote(a) for a in args)
            stdin, stdout, stderr = self._client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            rc = stdout.channel.recv_exit_status()
            return ExecResult(ok=True, returncode=rc, stdout=out, stderr=err)
        except Exception as e:  # noqa: BLE001
            kind = ReviewReason.ERROR
            msg = str(e)
            if "Authentication" in msg or "Permission" in msg:
                kind = ReviewReason.PERMISSION_DENIED
            elif "timed out" in msg.lower():
                kind = ReviewReason.ERROR
            return ExecResult(ok=False, returncode=None, stdout="", stderr="",
                               error=f"SSH 실행 오류: {msg}", error_kind=kind)

    def close(self):
        if self._client is not None:
            self._client.close()
            self._client = None


def _shell_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)
