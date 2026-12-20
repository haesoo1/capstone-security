"""공통 판정 모델. docs/DATA_MODEL.md 참고."""
from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    REVIEW = "REVIEW"


class ReviewReason(str, Enum):
    MANUAL = "MANUAL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass
class ExecResult:
    """명령 실행 1회의 결과. 로컬/원격 실행기가 공통으로 반환한다."""
    ok: bool  # 명령 자체가 실행되었는지 (존재 여부/판정과 무관)
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None = None  # ok=False일 때 원인 설명(타임아웃, 권한 등)
    error_kind: ReviewReason | None = None


@dataclass
class SubCheckResult:
    """하나의 CIS 하위 점검(cis_refs 중 하나)에 대한 결과."""
    cis_num: str
    verdict: Verdict
    review_reason: ReviewReason | None
    current_value: str
    expected_value: str
    detail: str


@dataclass
class ItemResult:
    """자체 진단 항목(server_items.json의 한 항목) 전체에 대한 최종 결과."""
    item_id: str
    verdict: Verdict
    review_reason: ReviewReason | None
    current_value: str
    expected_value: str
    reason_text: str
    duration_ms: int
    sub_results: list[SubCheckResult] = field(default_factory=list)


def combine_sub_results(sub_results: list[SubCheckResult]) -> tuple[Verdict, ReviewReason | None, str]:
    """묶음 항목 판정 규칙 (docs/DATA_MODEL.md 3절):
    - 하나라도 FAIL -> FAIL
    - FAIL 없고 하나라도 REVIEW -> REVIEW (가장 먼저 발견된 reason 채택)
    - 전부 PASS -> PASS
    """
    fails = [s for s in sub_results if s.verdict == Verdict.FAIL]
    if fails:
        text = "; ".join(f"{s.cis_num}: {s.detail}" for s in fails)
        return Verdict.FAIL, None, text
    reviews = [s for s in sub_results if s.verdict == Verdict.REVIEW]
    if reviews:
        text = "; ".join(f"{s.cis_num}: {s.detail}" for s in reviews)
        return Verdict.REVIEW, reviews[0].review_reason, text
    text = "; ".join(f"{s.cis_num}: {s.detail}" for s in sub_results)
    return Verdict.PASS, None, text
