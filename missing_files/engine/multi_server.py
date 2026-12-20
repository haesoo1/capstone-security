"""SSH 다중 서버 진단: 여러 서버를 순차적으로(동시 실행 아님) 진단한다.
마스터 프롬프트 요구사항: 다중 서버 점검은 순차 실행, 최소 권한(전체 무조건 sudo 아님).
"""
import time
from dataclasses import dataclass

from db.database import save_scan
from engine.diagnose import run_all
from engine.executor import SSHExecutor
from engine.models import ItemResult
from engine.scoring import ScoreResult, calc_score


@dataclass
class ServerScanOutcome:
    server_id: int
    server_name: str
    ok: bool
    scan_id: int | None
    score: ScoreResult | None
    duration_ms: int
    error: str | None


def scan_servers_sequentially(conn, servers: list, items: list[dict]) -> list[ServerScanOutcome]:
    """등록된 서버 목록을 하나씩(동시 아님) SSH로 접속해 서버 진단 25개를 실행하고 DB에 저장한다.
    한 서버의 연결 실패가 다른 서버 진단을 막지 않는다 — 각 서버는 독립적으로 처리된다."""
    outcomes: list[ServerScanOutcome] = []
    for server in servers:
        start = time.monotonic()
        ex = SSHExecutor(server["host"], server["ssh_username"], server["ssh_key_path"], server["port"])
        try:
            results: list[ItemResult] = run_all(ex, items)
        except Exception as e:  # noqa: BLE001 - 한 서버 실패가 전체 순회를 막으면 안 됨
            duration_ms = int((time.monotonic() - start) * 1000)
            outcomes.append(ServerScanOutcome(
                server_id=server["id"], server_name=server["name"], ok=False,
                scan_id=None, score=None, duration_ms=duration_ms, error=str(e),
            ))
            continue
        finally:
            ex.close()
        duration_ms = int((time.monotonic() - start) * 1000)
        score = calc_score(items, results)
        scan_id = save_scan(conn, server["id"], "server", results, score, duration_ms, is_real_target=True)
        outcomes.append(ServerScanOutcome(
            server_id=server["id"], server_name=server["name"], ok=True,
            scan_id=scan_id, score=score, duration_ms=duration_ms, error=None,
        ))
    return outcomes
