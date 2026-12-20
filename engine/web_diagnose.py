"""웹 진단 최상위 실행기 (engine/diagnose.py의 웹 버전). host/port만 받아 네트워크로 직접 점검한다."""
import json
import time
from pathlib import Path

from engine.models import ItemResult, ReviewReason, Verdict, combine_sub_results
from engine.web_registry import get_web_check_function

ROOT = Path(__file__).resolve().parent.parent
WEB_ITEMS_PATH = ROOT / "data" / "definitions" / "web_items.json"


def load_web_items() -> list[dict]:
    data = json.loads(WEB_ITEMS_PATH.read_text(encoding="utf-8"))
    return data["items"]


def run_web_item(item: dict, host: str, http_port: int = 80, https_port: int = 443) -> ItemResult:
    start = time.monotonic()
    try:
        check_fn = get_web_check_function(item["check_id"])
    except KeyError as e:
        return ItemResult(
            item_id=item["id"], verdict=Verdict.REVIEW, review_reason=ReviewReason.ERROR,
            current_value="", expected_value=item.get("expected_value", ""),
            reason_text=str(e), duration_ms=0, sub_results=[],
        )

    port = http_port if item["check_id"] == "chk_http_to_https_redirect" else https_port
    try:
        sub_results = check_fn(host, port)
    except Exception as e:  # noqa: BLE001 - 개별 항목 예외로 전체 스캔이 죽으면 안 됨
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


def run_all_web(host: str, http_port: int = 80, https_port: int = 443,
                items: list[dict] | None = None) -> list[ItemResult]:
    items = items if items is not None else load_web_items()
    return [run_web_item(item, host, http_port, https_port) for item in items]
