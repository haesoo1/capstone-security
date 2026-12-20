"""scripts/measure_performance.py의 순수 집계 로직(summarize) 단위 테스트."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "measure_performance.py"
spec = importlib.util.spec_from_file_location("measure_performance", SCRIPT_PATH)
measure_performance = importlib.util.module_from_spec(spec)
sys.modules["measure_performance"] = measure_performance
spec.loader.exec_module(measure_performance)

summarize = measure_performance.summarize


def _row(duration_ms, scan_type="server", is_real_target=1):
    return {"duration_ms": duration_ms, "scan_type": scan_type, "is_real_target": is_real_target}


def test_summarize_empty_rows_returns_zero_count():
    result = summarize([], is_real_target=1)
    assert result == {"count": 0}


def test_summarize_filters_by_is_real_target():
    rows = [_row(100, is_real_target=1), _row(200, is_real_target=0)]
    real = summarize(rows, is_real_target=1)
    mock = summarize(rows, is_real_target=0)
    assert real["count"] == 1
    assert real["mean_ms"] == 100
    assert mock["count"] == 1
    assert mock["mean_ms"] == 200


def test_summarize_computes_stats_correctly():
    rows = [_row(100), _row(200), _row(300)]
    result = summarize(rows, is_real_target=1)
    assert result["count"] == 3
    assert result["mean_ms"] == 200.0
    assert result["min_ms"] == 100
    assert result["max_ms"] == 300
    assert result["median_ms"] == 200.0


def test_summarize_breaks_down_by_scan_type():
    rows = [_row(100, scan_type="server"), _row(50, scan_type="web"), _row(150, scan_type="server")]
    result = summarize(rows, is_real_target=1)
    assert result["by_scan_type"]["server"]["count"] == 2
    assert result["by_scan_type"]["web"]["count"] == 1
    assert result["by_scan_type"]["web"]["mean_ms"] == 50


def test_summarize_ignores_rows_with_null_duration():
    rows = [_row(100), _row(None)]
    result = summarize(rows, is_real_target=1)
    assert result["count"] == 1
