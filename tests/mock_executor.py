"""단위 테스트 전용 가상 실행기. 실제 서버 값이 아님 (artifacts 명명 규칙상 mock_ 데이터에 해당)."""
from engine.executor import CommandExecutor
from engine.models import ExecResult, ReviewReason


class MockExecutor(CommandExecutor):
    """args를 키로 미리 정의한 ExecResult를 반환한다.
    키는 'args 리스트를 공백으로 join한 문자열의 부분 일치'로 가장 먼저 매칭되는 규칙을 사용한다.
    """

    def __init__(self, rules: list[tuple[str, ExecResult]], default: ExecResult | None = None):
        self.rules = rules
        self.default = default or ExecResult(ok=False, returncode=None, stdout="", stderr="",
                                              error="mock: 정의되지 않은 명령", error_kind=ReviewReason.ERROR)
        self.calls: list[list[str]] = []

    def run(self, args: list[str], timeout: int = 10) -> ExecResult:
        self.calls.append(args)
        joined = " ".join(args)
        for pattern, result in self.rules:
            if pattern in joined:
                return result
        return self.default


def ok(stdout: str = "", returncode: int = 0, stderr: str = "") -> ExecResult:
    return ExecResult(ok=True, returncode=returncode, stdout=stdout, stderr=stderr)


def denied() -> ExecResult:
    return ExecResult(ok=False, returncode=None, stdout="", stderr="",
                       error="mock: 권한 부족", error_kind=ReviewReason.PERMISSION_DENIED)
