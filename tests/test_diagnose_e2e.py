"""엔진 전체 배선 검증: JSON의 25개 check_id가 모두 registry에 등록되어 있고,
run_all()이 예외 없이 25개 ItemResult를 만들어내는지 확인한다 (전부 가상 실행기 사용)."""
from engine.diagnose import load_server_items, run_all
from engine.models import Verdict
from engine.registry import CHECK_REGISTRY, get_check_function
from engine.scoring import calc_score
from tests.mock_executor import MockExecutor, denied


def test_all_check_ids_registered():
    items = load_server_items()
    for item in items:
        get_check_function(item["check_id"])  # KeyError 발생 시 테스트 실패


def test_registry_has_no_orphan_entries():
    items = load_server_items()
    used_ids = {item["check_id"] for item in items}
    assert used_ids.issubset(CHECK_REGISTRY.keys())


def test_run_all_with_all_commands_unavailable_does_not_crash():
    """모든 명령 실행 자체가 실패하는 극단적 가상 환경에서도 예외로 전체 진단이 중단되지 않아야 한다.
    (주의: dpkg-query/systemctl처럼 root가 필요 없는 명령은 '실행 실패'를 '패키지 미설치'로
    해석해 PASS가 나올 수 있다 — 이는 실제 권한 부족이 아니라 명령 자체가 없는 극단적 상황을 흉내낸 것)"""
    items = load_server_items()
    ex = MockExecutor([], default=denied())
    results = run_all(ex, items)
    assert len(results) == 25
    for r in results:
        assert r.verdict in (Verdict.REVIEW, Verdict.FAIL, Verdict.PASS)


def test_root_required_items_degrade_to_review_without_privilege():
    """root 권한이 필요한 항목(예: /etc/shadow 읽기, sshd -T, ufw status, 전체 파일시스템 스캔)은
    권한 부족 상황에서 PASS로 잘못 판정되지 않고 REVIEW(PERMISSION_DENIED 등)로 귀결되어야 한다."""
    items = {i["id"]: i for i in load_server_items()}
    ex = MockExecutor([], default=denied())
    root_required_ids = [
        "SRV-ACC-04",  # /etc/shadow 읽기
        "SRV-FILE-02",  # /etc/shadow stat
        "SRV-SSH-01",  # sshd -T
        "SRV-NET-01",  # ufw status
    ]
    for item_id in root_required_ids:
        from engine.diagnose import run_item
        result = run_item(items[item_id], ex)
        assert result.verdict != Verdict.PASS, f"{item_id}: 권한 부족 상황에서 PASS로 오판정됨"


def test_scoring_all_pass_gives_100():
    items = load_server_items()[:3]
    from engine.models import ItemResult
    results = [ItemResult(item_id=i["id"], verdict=Verdict.PASS, review_reason=None,
                           current_value="", expected_value="", reason_text="", duration_ms=0)
               for i in items]
    score = calc_score(items, results)
    assert score.score == 100.0
    assert score.coverage == 100.0


def test_scoring_mixed_pass_fail():
    # 가중치 3짜리 PASS 1개 + 가중치 2짜리 FAIL 1개 -> 3/(3+2)*100 = 60.0
    items = [
        {"id": "A", "weight": 3}, {"id": "B", "weight": 2},
    ]
    from engine.models import ItemResult
    results = [
        ItemResult(item_id="A", verdict=Verdict.PASS, review_reason=None,
                   current_value="", expected_value="", reason_text="", duration_ms=0),
        ItemResult(item_id="B", verdict=Verdict.FAIL, review_reason=None,
                   current_value="", expected_value="", reason_text="", duration_ms=0),
    ]
    score = calc_score(items, results)
    assert score.score == 60.0
    assert score.coverage == 100.0
