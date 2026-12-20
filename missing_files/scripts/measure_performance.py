"""성능 평가 자동화 스크립트 (STEP 7 대비).

DB에 이미 저장된 scans 레코드(실제 duration_ms)를 집계해 CSV/JSON/Markdown으로 artifacts/performance/에 저장한다.
**이 스크립트는 숫자를 새로 만들어내지 않는다** — scan_server/scan_web/scan_servers_sequentially를 실행해
DB에 실측치가 쌓인 뒤에만 의미 있는 결과가 나온다. DB가 비어 있으면 "측정된 스캔 없음"이라고 그대로 출력한다.

실제 VM 대상(is_real_target=1)과 단위 테스트/가상 환경에서 생성된 스캔(is_real_target=0)을 항상 분리해서 보여준다.

사용법:
    venv\\Scripts\\python.exe scripts\\measure_performance.py
"""
import csv
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from db.database import get_connection  # noqa: E402

OUT_DIR = ROOT / "artifacts" / "performance"


def fetch_scan_rows(conn):
    return conn.execute(
        "SELECT id, server_id, scan_type, executed_at, duration_ms, score, coverage, "
        "safe_count, vuln_count, review_count, applicable_count, is_real_target "
        "FROM scans ORDER BY executed_at"
    ).fetchall()


def summarize(rows, is_real_target: int) -> dict:
    subset = [r for r in rows if r["is_real_target"] == is_real_target and r["duration_ms"] is not None]
    if not subset:
        return {"count": 0}
    durations = [r["duration_ms"] for r in subset]
    by_type = {}
    for scan_type in ("server", "web"):
        type_subset = [r["duration_ms"] for r in subset if r["scan_type"] == scan_type]
        if type_subset:
            by_type[scan_type] = {
                "count": len(type_subset),
                "mean_ms": round(statistics.mean(type_subset), 1),
                "min_ms": min(type_subset),
                "max_ms": max(type_subset),
                "median_ms": round(statistics.median(type_subset), 1),
            }
    return {
        "count": len(subset),
        "mean_ms": round(statistics.mean(durations), 1),
        "min_ms": min(durations),
        "max_ms": max(durations),
        "median_ms": round(statistics.median(durations), 1),
        "by_scan_type": by_type,
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_connection()
    rows = fetch_scan_rows(conn)
    conn.close()

    real_summary = summarize(rows, 1)
    mock_summary = summarize(rows, 0)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")

    result = {
        "generated_at_utc": timestamp,
        "note": "duration_ms는 실제로 scan_server/scan_web/scan_servers_sequentially 실행 시 측정된 값만 집계한다. "
                "이 스크립트가 숫자를 추정/생성하지 않는다.",
        "real_vm_scans": real_summary,
        "mock_or_unverified_scans": mock_summary,
        "raw_row_count": len(rows),
    }

    json_prefix = "real_vm_" if real_summary.get("count", 0) > 0 else "mock_"
    json_path = OUT_DIR / f"{json_prefix}performance_summary_{timestamp}.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    csv_path = OUT_DIR / f"{json_prefix}performance_rows_{timestamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["scan_id", "server_id", "scan_type", "executed_at", "duration_ms",
                          "score", "coverage", "safe_count", "vuln_count", "review_count",
                          "applicable_count", "is_real_target"])
        for r in rows:
            writer.writerow([r["id"], r["server_id"], r["scan_type"], r["executed_at"],
                              r["duration_ms"], r["score"], r["coverage"], r["safe_count"],
                              r["vuln_count"], r["review_count"], r["applicable_count"],
                              r["is_real_target"]])

    md_lines = [
        "# 성능 평가 결과",
        "",
        f"생성 시각(UTC): {timestamp}",
        "",
        "**이 표의 모든 수치는 DB에 실제로 저장된 scans.duration_ms 값을 집계한 것이며, 가정/추정치가 아니다.**",
        "",
        "## 실제 VM 대상 스캔 (is_real_target=1)",
    ]
    if real_summary.get("count", 0) == 0:
        md_lines.append("실제 VM 대상으로 측정된 스캔이 아직 없습니다. (STEP 3 VM 설치 완료 후 scan_server/scan_web 실행 필요)")
    else:
        md_lines.append(f"- 총 {real_summary['count']}건, 평균 {real_summary['mean_ms']}ms, "
                         f"중앙값 {real_summary['median_ms']}ms, 최소 {real_summary['min_ms']}ms, "
                         f"최대 {real_summary['max_ms']}ms")
        for scan_type, s in real_summary.get("by_scan_type", {}).items():
            md_lines.append(f"  - {scan_type}: {s['count']}건, 평균 {s['mean_ms']}ms "
                             f"(최소 {s['min_ms']}ms / 최대 {s['max_ms']}ms)")

    md_lines += ["", "## 단위 테스트/가상 환경 스캔 (is_real_target=0)"]
    if mock_summary.get("count", 0) == 0:
        md_lines.append("해당 없음.")
    else:
        md_lines.append(f"- 총 {mock_summary['count']}건, 평균 {mock_summary['mean_ms']}ms "
                         f"(참고용 — 실제 VM 성능 수치 아님)")

    md_path = OUT_DIR / f"{json_prefix}performance_report_{timestamp}.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print(f"작성됨: {json_path.name}, {csv_path.name}, {md_path.name}")
    print(f"실제 VM 스캔 {real_summary.get('count', 0)}건 / 가상·미검증 스캔 {mock_summary.get('count', 0)}건 집계")


if __name__ == "__main__":
    main()
