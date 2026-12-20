"""Flask 라우트. 모든 버튼은 실제 백엔드 기능과 연결한다(장식용 버튼 없음)."""
import time

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for

from db.database import (add_server, get_connection, get_latest_baseline, get_latest_scan,
                          get_scan_results, list_baseline_changes, list_scans, list_servers,
                          save_baseline, save_baseline_changes, save_scan)
from engine.baseline import FileSnapshot, affected_item_ids, capture_snapshots, compare_snapshots
from engine.comparison import compare_scans, summarize_comparison
from engine.diagnose import run_all
from engine.executor import SSHExecutor
from engine.multi_server import scan_servers_sequentially
from engine.scoring import calc_score
from engine.web_diagnose import run_all_web

bp = Blueprint("main", __name__)


def _conn():
    return get_connection()


@bp.route("/")
def dashboard():
    conn = _conn()
    servers = list_servers(conn)
    server_summaries = []
    for s in servers:
        latest = get_latest_scan(conn, s["id"], "server")
        latest_web = get_latest_scan(conn, s["id"], "web")
        # 점수 추이 그래프용 — 실제 server 진단 이력만, 오래된 순으로 정렬(실측치, 가짜 데이터 아님)
        history = [r for r in list_scans(conn, s["id"]) if r["scan_type"] == "server"]
        score_trend = list(reversed(history))
        server_summaries.append({
            "server": s, "latest_scan": latest, "latest_web_scan": latest_web,
            "score_trend": score_trend,
        })
    recent_scans = list_scans(conn)[:10]

    # 조치 전후 비교 차트용 — 서버 진단 이력이 2회 이상인 서버 중 가장 이력이 긴 서버의
    # 최초 스캔(before) vs 최신 스캔(after)을 자동 비교(하드코딩 없이 실제 DB 이력 기반)
    auto_compare = None
    best = max(server_summaries, key=lambda s: len(s["score_trend"]), default=None)
    if best and len(best["score_trend"]) >= 2:
        before_scan = best["score_trend"][0]
        after_scan = best["score_trend"][-1]
        before_results = get_scan_results(conn, before_scan["id"])
        after_results = get_scan_results(conn, after_scan["id"])
        comparisons = compare_scans(before_results, after_results)
        summary = summarize_comparison(comparisons)
        auto_compare = {
            "server_name": best["server"]["name"],
            "before_scan": before_scan, "after_scan": after_scan, "summary": summary,
        }
    conn.close()
    return render_template(
        "dashboard.html",
        server_summaries=server_summaries,
        recent_scans=recent_scans,
        auto_compare=auto_compare,
    )


@bp.route("/servers", methods=["GET", "POST"])
def servers():
    conn = _conn()
    if request.method == "POST":
        name = request.form["name"].strip()
        host = request.form["host"].strip()
        port = int(request.form.get("port") or 22)
        ssh_username = request.form.get("ssh_username", "").strip() or None
        ssh_key_path = request.form.get("ssh_key_path", "").strip() or None
        role = request.form.get("role", "").strip()
        description = request.form.get("description", "").strip()
        add_server(conn, name, host, port, ssh_username, ssh_key_path, description, role)
        flash(f"서버 '{name}'을(를) 등록했습니다.", "success")
        conn.close()
        return redirect(url_for("main.servers"))
    all_servers = list_servers(conn)
    conn.close()
    return render_template("servers.html", servers=all_servers)


@bp.route("/servers/<int:server_id>/register_host_key", methods=["POST"])
def register_host_key(server_id):
    conn = _conn()
    server = next((s for s in list_servers(conn) if s["id"] == server_id), None)
    conn.close()
    if server is None:
        flash("서버를 찾을 수 없습니다.", "error")
        return redirect(url_for("main.servers"))
    try:
        fingerprint = SSHExecutor.register_new_host(server["host"], server["port"])
        flash(f"호스트 키 등록 완료. Fingerprint: {fingerprint} — 반드시 서버 관리자가 직접 확인한 값과 "
              f"일치하는지 확인하세요.", "success")
    except Exception as e:  # noqa: BLE001
        flash(f"호스트 키 등록 실패: {e}", "error")
    return redirect(url_for("main.servers"))


@bp.route("/servers/<int:server_id>/scan", methods=["POST"])
def scan_server(server_id):
    conn = _conn()
    server = next((s for s in list_servers(conn) if s["id"] == server_id), None)
    if server is None:
        conn.close()
        flash("서버를 찾을 수 없습니다.", "error")
        return redirect(url_for("main.servers"))

    items = current_app.config["SERVER_ITEMS"]
    ex = SSHExecutor(server["host"], server["ssh_username"], server["ssh_key_path"], server["port"])
    start = time.monotonic()
    try:
        results = run_all(ex, items)
    except Exception as e:  # noqa: BLE001
        conn.close()
        flash(f"진단 실행 실패 (SSH 연결 등 확인 필요): {e}", "error")
        return redirect(url_for("main.servers"))
    finally:
        ex.close()
    duration_ms = int((time.monotonic() - start) * 1000)
    score = calc_score(items, results)
    scan_id = save_scan(conn, server_id, "server", results, score, duration_ms, is_real_target=True)
    conn.close()
    flash(f"진단 완료 (소요 {duration_ms}ms). 점수: {score.score if score.score is not None else 'N/A'}", "success")
    return redirect(url_for("main.scan_detail", scan_id=scan_id))


@bp.route("/servers/scan_all", methods=["POST"])
def scan_all_servers():
    """등록된 모든 서버를 순차적으로(동시 실행 아님) 서버 진단 25개 실행. 다중 서버 관리 기능."""
    conn = _conn()
    all_servers = list_servers(conn)
    if not all_servers:
        conn.close()
        flash("등록된 서버가 없습니다.", "error")
        return redirect(url_for("main.servers"))
    items = current_app.config["SERVER_ITEMS"]
    outcomes = scan_servers_sequentially(conn, all_servers, items)
    conn.close()
    ok_count = sum(1 for o in outcomes if o.ok)
    flash(f"전체 서버 순차 진단 완료: {ok_count}/{len(outcomes)}개 성공.", "success")
    return render_template("multi_scan_result.html", outcomes=outcomes)


@bp.route("/servers/<int:server_id>/scan_web", methods=["POST"])
def scan_web(server_id):
    """등록된 서버의 host를 웹 서비스 대상으로 삼아 웹 보안 8개 항목을 점검한다.
    서버(SSH 기반) 진단과 완전히 독립적인 네트워크 호출이며 점수도 절대 합산하지 않는다."""
    conn = _conn()
    server = next((s for s in list_servers(conn) if s["id"] == server_id), None)
    if server is None:
        conn.close()
        flash("서버를 찾을 수 없습니다.", "error")
        return redirect(url_for("main.servers"))

    items = current_app.config["WEB_ITEMS"]
    http_port = int(request.form.get("http_port") or 80)
    https_port = int(request.form.get("https_port") or 443)
    start = time.monotonic()
    try:
        results = run_all_web(server["host"], http_port, https_port, items)
    except Exception as e:  # noqa: BLE001
        conn.close()
        flash(f"웹 진단 실행 실패: {e}", "error")
        return redirect(url_for("main.servers"))
    duration_ms = int((time.monotonic() - start) * 1000)
    score = calc_score(items, results)
    scan_id = save_scan(conn, server_id, "web", results, score, duration_ms, is_real_target=True)
    conn.close()
    flash(f"웹 진단 완료 (소요 {duration_ms}ms). 점수: {score.score if score.score is not None else 'N/A'}",
          "success")
    return redirect(url_for("main.scan_detail", scan_id=scan_id))


def _get_server_or_none(conn, server_id):
    return next((s for s in list_servers(conn) if s["id"] == server_id), None)


@bp.route("/servers/<int:server_id>/capture_baseline", methods=["POST"])
def capture_baseline(server_id):
    """주요 설정 파일 SHA-256/권한/소유자를 현재 기준선으로 저장한다(관리자 승인 = 이 버튼을 누른 행위 자체).
    자동으로 갱신되지 않으며, 반드시 사용자가 이 버튼을 눌러야만 기준선이 바뀐다."""
    conn = _conn()
    server = _get_server_or_none(conn, server_id)
    if server is None:
        conn.close()
        flash("서버를 찾을 수 없습니다.", "error")
        return redirect(url_for("main.servers"))
    try:
        ex = SSHExecutor(server["host"], server["ssh_username"], server["ssh_key_path"], server["port"])
        try:
            snapshots = capture_snapshots(ex)
        finally:
            ex.close()
        save_baseline(conn, server_id, snapshots, approved=True)
        flash(f"기준선 저장 완료: 파일 {len(snapshots)}개.", "success")
    except Exception as e:  # noqa: BLE001
        flash(f"기준선 저장 실패: {e}", "error")
    conn.close()
    return redirect(url_for("main.servers"))


@bp.route("/servers/<int:server_id>/check_baseline", methods=["POST"])
def check_baseline(server_id):
    """저장된 기준선과 현재 상태를 비교한다(읽기 전용, 기준선 자체는 갱신하지 않음)."""
    conn = _conn()
    server = _get_server_or_none(conn, server_id)
    if server is None:
        conn.close()
        flash("서버를 찾을 수 없습니다.", "error")
        return redirect(url_for("main.servers"))

    baseline_rows = get_latest_baseline(conn, server_id)
    if not baseline_rows:
        conn.close()
        flash("저장된 기준선이 없습니다. 먼저 '기준선 승인·저장'을 실행하세요.", "error")
        return redirect(url_for("main.servers"))

    old_snapshots = [
        FileSnapshot(path=r["path"], exists=bool(r["exists_flag"]), sha256=r["sha256"],
                     mode=r["mode"], owner=r["owner"], group=r["group_name"])
        for r in baseline_rows
    ]
    try:
        ex = SSHExecutor(server["host"], server["ssh_username"], server["ssh_key_path"], server["port"])
        try:
            new_snapshots = capture_snapshots(ex, patterns=[s.path for s in old_snapshots])
        finally:
            ex.close()
    except Exception as e:  # noqa: BLE001
        conn.close()
        flash(f"설정 변경 점검 실패: {e}", "error")
        return redirect(url_for("main.servers"))

    changes = compare_snapshots(old_snapshots, new_snapshots)
    if changes:
        save_baseline_changes(conn, server_id, changes)
        affected = affected_item_ids(changes)
        flash(f"변경 감지: {len(changes)}건. 영향받는 진단 항목: {', '.join(affected) or '없음'}", "error")
    else:
        flash("기준선과 일치 — 변경 없음.", "success")

    # 둘 다 해시를 못 읽어 "변경 없음/있음" 판단 자체가 불가능한 파일은 DB에 매번 쌓지 않고
    # 이번 점검 1회에 한해서만 안내한다(휘발성, hash_error 필드는 저장되지 않음).
    unverifiable_now = sorted({s.path for s in new_snapshots if s.exists and s.sha256 is None and s.hash_error})
    if unverifiable_now:
        flash(
            f"내용 검증 불가(읽기 권한 부족 등) {len(unverifiable_now)}건: {', '.join(unverifiable_now)}",
            "error",
        )
    conn.close()
    return redirect(url_for("main.baseline_changes_view", server_id=server_id))


@bp.route("/servers/<int:server_id>/baseline_changes")
def baseline_changes_view(server_id):
    conn = _conn()
    server = _get_server_or_none(conn, server_id)
    changes = list_baseline_changes(conn, server_id)
    conn.close()
    return render_template("baseline_changes.html", server=server, changes=changes)


@bp.route("/scans/<int:scan_id>")
def scan_detail(scan_id):
    conn = _conn()
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if scan is None:
        conn.close()
        flash("진단 이력을 찾을 수 없습니다.", "error")
        return redirect(url_for("main.dashboard"))
    results = get_scan_results(conn, scan_id)
    server = conn.execute("SELECT * FROM servers WHERE id=?", (scan["server_id"],)).fetchone()
    conn.close()

    item_source = current_app.config["WEB_ITEMS"] if scan["scan_type"] == "web" else current_app.config["SERVER_ITEMS"]
    items_by_id = {i["id"]: i for i in item_source}
    enriched = []
    for r in results:
        item_def = items_by_id.get(r["item_id"], {})
        enriched.append({"result": r, "item": item_def})
    risk_filter = request.args.get("risk")
    if risk_filter:
        enriched = [e for e in enriched if e["item"].get("risk") == risk_filter]

    return render_template("scan_detail.html", scan=scan, server=server, results=enriched,
                            risk_filter=risk_filter)


@bp.route("/compare")
def compare():
    """두 진단 결과(scan_id)를 비교한다. 같은 서버/같은 scan_type끼리 비교하는 것을 권장하되,
    강제하지는 않고 다를 경우 화면에 경고만 표시한다(판단은 사용자 몫)."""
    before_id = request.args.get("before", type=int)
    after_id = request.args.get("after", type=int)
    conn = _conn()
    all_scans = list_scans(conn)
    if not before_id or not after_id:
        servers_by_id = {s["id"]: s for s in list_servers(conn)}
        conn.close()
        return render_template("compare_select.html", scans=all_scans, servers_by_id=servers_by_id)

    before_scan = conn.execute("SELECT * FROM scans WHERE id=?", (before_id,)).fetchone()
    after_scan = conn.execute("SELECT * FROM scans WHERE id=?", (after_id,)).fetchone()
    if before_scan is None or after_scan is None:
        conn.close()
        flash("비교할 진단 이력을 찾을 수 없습니다.", "error")
        return redirect(url_for("main.compare"))

    before_results = get_scan_results(conn, before_id)
    after_results = get_scan_results(conn, after_id)
    conn.close()

    comparisons = compare_scans(before_results, after_results)
    summary = summarize_comparison(comparisons)
    type_mismatch = before_scan["scan_type"] != after_scan["scan_type"]
    same_scan = before_id == after_id
    server_mismatch = before_scan["server_id"] != after_scan["server_id"]

    item_source = (current_app.config["WEB_ITEMS"] if after_scan["scan_type"] == "web"
                   else current_app.config["SERVER_ITEMS"])
    items_by_id = {i["id"]: i for i in item_source}

    return render_template(
        "compare_result.html", before_scan=before_scan, after_scan=after_scan,
        comparisons=comparisons, summary=summary, type_mismatch=type_mismatch,
        same_scan=same_scan, server_mismatch=server_mismatch,
        items_by_id=items_by_id,
    )


@bp.route("/history")
def history():
    conn = _conn()
    scans = list_scans(conn)
    servers_by_id = {s["id"]: s for s in list_servers(conn)}
    conn.close()
    return render_template("history.html", scans=scans, servers_by_id=servers_by_id)


@bp.route("/reports/<int:scan_id>")
def report(scan_id):
    conn = _conn()
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if scan is None:
        conn.close()
        flash("진단 이력을 찾을 수 없습니다.", "error")
        return redirect(url_for("main.dashboard"))
    results = get_scan_results(conn, scan_id)
    server = conn.execute("SELECT * FROM servers WHERE id=?", (scan["server_id"],)).fetchone()
    conn.close()
    item_source = current_app.config["WEB_ITEMS"] if scan["scan_type"] == "web" else current_app.config["SERVER_ITEMS"]
    items_by_id = {i["id"]: i for i in item_source}
    enriched = [{"result": r, "item": items_by_id.get(r["item_id"], {})} for r in results]
    return render_template("report.html", scan=scan, server=server, results=enriched)
