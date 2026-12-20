"""점수/커버리지 계산. docs/DATA_MODEL.md 4절. 가중치 상수는 절대 하드코딩하지 않고
항목 정의(weight 필드)에서 매번 합산한다."""
from dataclasses import dataclass

from engine.models import ItemResult, Verdict


@dataclass
class ScoreResult:
    score: float | None  # None이면 'N/A' (분모 0)
    coverage: float | None  # None이면 적용대상 0개
    safe_weight: int
    vuln_weight: int
    review_count: int
    safe_count: int
    vuln_count: int
    applicable_count: int


def weight_by_id(items: list[dict]) -> dict[str, int]:
    return {item["id"]: item["weight"] for item in items}


def calc_score(items: list[dict], results: list[ItemResult],
                applicable_filter=None) -> ScoreResult:
    """applicable_filter(item_id) -> bool : NOT_APPLICABLE 등으로 적용대상에서 제외할 때 사용.
    기본은 모든 항목을 적용대상으로 본다."""
    weights = weight_by_id(items)
    applicable_filter = applicable_filter or (lambda _id: True)

    safe_weight = 0
    vuln_weight = 0
    safe_count = 0
    vuln_count = 0
    review_count = 0
    applicable_count = 0

    for r in results:
        if not applicable_filter(r.item_id):
            continue
        applicable_count += 1
        w = weights[r.item_id]
        if r.verdict == Verdict.PASS:
            safe_weight += w
            safe_count += 1
        elif r.verdict == Verdict.FAIL:
            vuln_weight += w
            vuln_count += 1
        else:
            review_count += 1

    denom = safe_weight + vuln_weight
    score = round(safe_weight / denom * 100, 1) if denom > 0 else None
    coverage = round((safe_count + vuln_count) / applicable_count * 100, 1) if applicable_count > 0 else None

    return ScoreResult(
        score=score, coverage=coverage,
        safe_weight=safe_weight, vuln_weight=vuln_weight,
        review_count=review_count, safe_count=safe_count, vuln_count=vuln_count,
        applicable_count=applicable_count,
    )
