"""조치 전후 비교(engine/comparison.py) 단위 테스트. sqlite3.Row 대신 dict로 대체해도 동작은 동일(키 접근만 사용)."""
from engine.comparison import compare_scans, summarize_comparison


def _row(item_id, verdict):
    return {"item_id": item_id, "verdict": verdict}


def test_compare_scans_detects_improvement():
    before = [_row("SRV-ACC-01", "FAIL")]
    after = [_row("SRV-ACC-01", "PASS")]
    result = compare_scans(before, after)
    assert len(result) == 1
    assert result[0].improved is True
    assert result[0].regressed is False
    assert result[0].changed is True


def test_compare_scans_detects_regression():
    before = [_row("SRV-ACC-01", "PASS")]
    after = [_row("SRV-ACC-01", "FAIL")]
    result = compare_scans(before, after)
    assert result[0].regressed is True
    assert result[0].improved is False


def test_compare_scans_review_to_pass_is_improvement():
    before = [_row("SRV-SSH-01", "REVIEW")]
    after = [_row("SRV-SSH-01", "PASS")]
    result = compare_scans(before, after)
    assert result[0].improved is True


def test_compare_scans_no_change():
    before = [_row("SRV-ACC-01", "PASS")]
    after = [_row("SRV-ACC-01", "PASS")]
    result = compare_scans(before, after)
    assert result[0].changed is False
    assert result[0].improved is False
    assert result[0].regressed is False


def test_compare_scans_handles_item_missing_in_one_side():
    before = [_row("SRV-ACC-01", "PASS")]
    after = [_row("SRV-ACC-01", "PASS"), _row("SRV-ACC-02", "FAIL")]
    result = compare_scans(before, after)
    ids = {c.item_id for c in result}
    assert ids == {"SRV-ACC-01", "SRV-ACC-02"}
    new_item = next(c for c in result if c.item_id == "SRV-ACC-02")
    assert new_item.before_verdict is None
    assert new_item.after_verdict == "FAIL"
    assert new_item.improved is False  # before가 None이면 개선/퇴보 판정 불가


def test_summarize_comparison_counts():
    before = [_row("A", "FAIL"), _row("B", "PASS"), _row("C", "PASS")]
    after = [_row("A", "PASS"), _row("B", "FAIL"), _row("C", "PASS")]
    comparisons = compare_scans(before, after)
    summary = summarize_comparison(comparisons)
    assert summary == {"total": 3, "improved": 1, "regressed": 1, "unchanged": 1}
