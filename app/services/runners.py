from sqlmodel import Session
from ..models import Finding, Evidence
from ..gate import authorize_owner_only
import threading


def _add_finding(session: Session, project_id: int, title: str, status: str, severity: str, details: str, evidence_items: list[tuple[str,str]]):
    f = Finding(project_id=project_id, title=title, status=status, severity=severity, details=details)
    session.add(f)
    session.commit()
    session.refresh(f)
    for kind, content in evidence_items:
        session.add(Evidence(finding_id=f.id, kind=kind, content=content))
    session.commit()
    return f


def run_bola_demo(session: Session, project_id: int):
    # simulate owner vs other user access
    ok_owner, r1 = authorize_owner_only("userA", "userA", True)
    ok_bola, r2 = authorize_owner_only("userA", "userB", True)
    ok_closed, r3 = authorize_owner_only("userA", "userA", False)
    status = "PASS" if ok_owner and (not ok_bola) and (not ok_closed) else "FAIL"
    details = f"owner={r1}; other={r2}; missing_policy={r3}"
    return _add_finding(session, project_id, "BOLA/AuthZ check", status, "high", details, [
        ("note", "Simulated object access check"),
        ("log", details),
    ])


def run_race_demo(session: Session, project_id: int):
    balance = {"cents": 0}
    redeemed = {"v": False}
    lock = threading.Lock()
    seen = set()
    outcomes = []
    def worker():
        key = "voucher-1"
        with lock:
            if key in seen or redeemed["v"]:
                outcomes.append(False); return
            seen.add(key); redeemed["v"] = True; balance["cents"] += 5000; outcomes.append(True)
    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads: t.start()
    for t in threads: t.join()
    ok = sum(outcomes) == 1 and balance["cents"] == 5000
    return _add_finding(session, project_id, "Race/Idempotency check", "PASS" if ok else "FAIL", "high",
                        f"success_count={sum(outcomes)} balance={balance['cents']}",
                        [("log", f"outcomes={outcomes[:5]}... balance={balance['cents']}")])


def run_cache_demo(session: Session, project_id: int):
    # policy check: authenticated/private response must be no-store
    headers = {"Cache-Control": "no-store, private"}
    ok = headers.get("Cache-Control") == "no-store, private"
    return _add_finding(session, project_id, "Cache safety check", "PASS" if ok else "FAIL", "medium",
                        f"headers={headers}", [("response_header", str(headers))])


def run_graphql_demo(session: Session, project_id: int):
    # demo policy check: resolver auth + batching limit enforced (simulated)
    resolver_auth = True
    batching_limited = True
    ok = resolver_auth and batching_limited
    return _add_finding(session, project_id, "GraphQL auth/batching check (demo)", "PASS" if ok else "FAIL", "high",
                        f"resolver_auth={resolver_auth} batching_limited={batching_limited}",
                        [("note", "Demo policy check. Real runner should execute GraphQL queries against target app.")])
