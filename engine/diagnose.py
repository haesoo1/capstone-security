"""최상위 진단 실행기: 항목 정의(JSON) + 실행기(executor) -> ItemResult 목록."""
import json
import time
from pathlib import Path

from engine.executor import CommandExecutor
from engine.models import ItemResult, ReviewReason, Verdict, combine_sub_results
from engine.registry import get_check_function

ROOT = Path(__file__).resolve().parent.parent
SERVER_ITEMS_PATH = ROOT / "data" / "definitions" / "server_items.json"


def load_server_items() -> list[dict]:
    data = json.loads(SERVER_ITEMS_PATH.read_text(encoding="utf-8"))
    return data["items"]


def run_item(item: dict, ex: CommandExecutor) -> ItemResult:
    start = time.monotonic()
    try:
        check_fn = get_check_function(item["check_id"])
    except KeyError as e:
        return ItemResult(
            item_id=item["id"], verdict=Verdict.REVIEW, review_reason=ReviewReason.ERROR,
            current_value="", expected_value=item.get("expected_value", ""),
            reason_text=str(e), duration_ms=0, sub_results=[],
        )
    try:
        sub_results = check_fn(ex)
    except Exception as e:  # noqa: BLE001 - 진단 엔진은 개별 항목 예외로 전체가 죽으면 안 됨
        duration_ms = int((time.monotonic() - start) * 1000)
        return ItemResult(
            item_id=item["id"], verdict=Verdict.REVIEW, review_reason=ReviewReason.ERROR,
            current_value="", expected_value=item.get("expected_value", ""),
            reason_text=f"체크 함수 실행 중 예외: {e}", duration_ms=duration_ms, sub_results=[],
        )
    verdict, review_reason, reason_text = combine_sub_results(sub_results)
    duration_ms = int((time.monotonic() - start) * 1000)
    current_value = "; ".join(f"{s.cis_num}={s.current_value}" for s in sub_results)
    return ItemResult(
        item_id=item["id"], verdict=verdict, review_reason=review_reason,
        current_value=current_value, expected_value=item.get("expected_value", ""),
        reason_text=reason_text, duration_ms=duration_ms, sub_results=sub_results,
    )


def run_all(ex: CommandExecutor, items: list[dict] | None = None) -> list[ItemResult]:
    items = items if items is not None else load_server_items()
    return [run_item(item, ex) for item in items]
