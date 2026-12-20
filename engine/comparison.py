"""조치 전후(또는 임의의 두 시점) 진단 비교. 동일 서버의 scan_results 2건을 item_id 기준으로 맞춰 비교한다.
서버 진단끼리, 웹 진단끼리만 비교해야 의미가 있으므로 scan_type이 다르면 호출 전에 걸러야 한다."""
from dataclasses import dataclass


@dataclass
class ItemComparison:
    item_id: str
    before_verdict: str | None
    after_verdict: str | None
    changed: bool
    improved: bool  # FAIL/REVIEW -> PASS
    regressed: bool  # PASS -> FAIL


_RANK = {"FAIL": 0, "REVIEW": 1, "PASS": 2}


def compare_scans(before_results, after_results) -> list[ItemComparison]:
    """before_results/after_results: db.database.get_scan_results()가 반환하는 sqlite3.Row 리스트."""
    before_by_id = {r["item_id"]: r["verdict"] for r in before_results}
    after_by_id = {r["item_id"]: r["verdict"] for r in after_results}
    all_ids = sorted(set(before_by_id) | set(after_by_id))

    comparisons = []
    for item_id in all_ids:
        b = before_by_id.get(item_id)
        a = after_by_id.get(item_id)
        changed = b != a
        improved = changed and b is not None and a is not None and _RANK.get(b, -1) < _RANK.get(a, -1)
        regressed = changed and b is not None and a is not None and _RANK.get(b, -1) > _RANK.get(a, -1)
        comparisons.append(ItemComparison(
            item_id=item_id, before_verdict=b, after_verdict=a,
            changed=changed, improved=improved, regressed=regressed,
        ))
    return comparisons


def summarize_comparison(comparisons: list[ItemComparison]) -> dict:
    return {
        "total": len(comparisons),
        "improved": sum(1 for c in comparisons if c.improved),
        "regressed": sum(1 for c in comparisons if c.regressed),
        "unchanged": sum(1 for c in comparisons if not c.changed),
    }
