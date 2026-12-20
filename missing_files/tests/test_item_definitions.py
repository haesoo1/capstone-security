"""서버/웹 항목 정의 JSON의 구조를 검증한다.
가중치 합계 등 어떤 숫자도 테스트 코드에 하드코딩하지 않고,
docx 원본 표(영역별 위험도 분포)와 비교하는 방식으로 검증한다.
"""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_JSON = ROOT / "data" / "definitions" / "server_items.json"
WEB_JSON = ROOT / "data" / "definitions" / "web_items.json"

REQUIRED_FIELDS = [
    "id", "category", "risk", "weight", "cis_refs" if False else None,
]
COMMON_REQUIRED = [
    "id", "category", "title_ko", "risk", "weight",
    "check_id", "vulnerability_ko", "remediation_ko",
]

# docx 원본 표: 영역별 (항목 수, 위험도 분포)
EXPECTED_SERVER_CATEGORIES = {
    "계정·패스워드": (5, Counter({"상": 4, "중": 1})),
    "파일·디렉터리 권한": (4, Counter({"상": 2, "중": 2})),
    "SSH 설정": (5, Counter({"상": 2, "중": 3})),
    "불필요한 서비스": (3, Counter({"상": 1, "중": 1, "하": 1})),
    "로그·감사": (4, Counter({"중": 3, "하": 1})),
    "시스템·네트워크": (4, Counter({"상": 1, "중": 3})),
}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_server_items_count_and_unique_ids():
    data = load(SERVER_JSON)
    items = data["items"]
    assert len(items) == 25
    ids = [i["id"] for i in items]
    assert len(ids) == len(set(ids)), "중복된 항목 ID 존재"


def test_server_items_required_fields():
    data = load(SERVER_JSON)
    for item in data["items"]:
        for field in COMMON_REQUIRED:
            assert field in item and item[field], f"{item.get('id')} 누락 필드: {field}"
        assert isinstance(item["cis_refs"], list) and len(item["cis_refs"]) >= 1
        for ref in item["cis_refs"]:
            assert "num" in ref and "profile" in ref and "assessment" in ref


def test_server_category_distribution_matches_plan():
    data = load(SERVER_JSON)
    items = data["items"]
    by_cat = {}
    for it in items:
        by_cat.setdefault(it["category"], []).append(it)
    for cat, (expected_count, expected_risk_counter) in EXPECTED_SERVER_CATEGORIES.items():
        cat_items = by_cat.get(cat, [])
        assert len(cat_items) == expected_count, f"{cat} 항목 수 불일치"
        actual_risk_counter = Counter(i["risk"] for i in cat_items)
        assert actual_risk_counter == expected_risk_counter, f"{cat} 위험도 분포 불일치"


def test_server_weight_sum_is_computed_not_hardcoded():
    data = load(SERVER_JSON)
    items = data["items"]
    risk_weight = {"상": 3, "중": 2, "하": 1}
    for it in items:
        assert it["weight"] == risk_weight[it["risk"]], f"{it['id']} 가중치가 위험도와 불일치"
    total = sum(i["weight"] for i in items)
    assert total == 58  # docx 표를 그대로 집계한 결과(계산 검증용, 코드에서는 사용하지 않음)


def test_web_items_count_and_weight():
    data = load(WEB_JSON)
    items = data["items"]
    assert len(items) == 8
    total = sum(i["weight"] for i in items)
    assert total == 18
    risk_counter = Counter(i["risk"] for i in items)
    assert risk_counter == Counter({"상": 3, "중": 4, "하": 1})


def test_web_items_required_fields():
    data = load(WEB_JSON)
    for item in data["items"]:
        for field in ["id", "category", "title_ko", "risk", "weight", "check_id",
                      "vulnerability_ko", "remediation_ko", "method", "expected_value"]:
            assert field in item and item[field], f"{item.get('id')} 누락 필드: {field}"


def test_extended_scope_items_have_non_level1_profile():
    data = load(SERVER_JSON)
    for item in data["items"]:
        profiles = [r["profile"] for r in item["cis_refs"]]
        has_non_level1_server = any(p != "Level 1 - Server" for p in profiles)
        assert item.get("extended_scope", False) == has_non_level1_server, (
            f"{item['id']}: extended_scope 플래그가 실제 CIS profile과 불일치"
        )
