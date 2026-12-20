"""server_items.json으로부터 CIS 매핑표(Markdown)를 생성한다.
존재하지 않는 CIS 번호를 손으로 적지 않기 위해, 항상 JSON에서 읽어 생성한다.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "definitions" / "server_items.json"
OUT = ROOT / "docs" / "CIS_MAPPING.md"


def main():
    data = json.loads(SRC.read_text(encoding="utf-8"))
    items = data["items"]
    lines = [
        "# CIS 매핑표 (자동 생성 — server_items.json 기준)",
        "",
        f"기준 문서: {data['benchmark_version']}",
        f"대상 OS: {data['target_os']}",
        "",
        "| 자체 ID | 영역 | 위험도 | 가중치 | 한글 제목 | CIS 번호 | CIS 프로파일 | 확장항목 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    total_weight = 0
    extended = []
    for it in items:
        total_weight += it["weight"]
        cis_str = ", ".join(r["num"] for r in it["cis_refs"])
        profiles = sorted(set(r["profile"] for r in it["cis_refs"]))
        profile_str = ", ".join(profiles)
        ext = "O" if it.get("extended_scope") else ""
        if it.get("extended_scope"):
            extended.append(it["id"])
        lines.append(
            f"| {it['id']} | {it['category']} | {it['risk']} | {it['weight']} | "
            f"{it['title_ko']} | {cis_str} | {profile_str} | {ext} |"
        )
    lines.append("")
    lines.append(f"항목 수: {len(items)}개, 가중치 합계: {total_weight}점 (JSON에서 자동 합산)")
    lines.append("")
    lines.append(f"Level 1 - Server가 아닌 CIS 권고를 포함하는 확장 항목: {', '.join(extended) if extended else '없음'}")
    lines.append("")
    lines.append(
        "주의: 위 표는 server_items.json을 그대로 읽어 생성한 것이며, "
        "CIS 원문의 Audit Procedure 전체 텍스트는 포함하지 않는다 (저작권 고려)."
    )
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"generated {OUT}, {len(items)} items, weight sum={total_weight}")


if __name__ == "__main__":
    main()
