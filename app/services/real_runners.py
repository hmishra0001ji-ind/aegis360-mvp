from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from sqlmodel import Session
from ..models import Finding, Evidence
import threading


def _save(session: Session, project_id: int, title: str, status: str, severity: str, details: str, evidence: list[tuple[str, str]]):
    f = Finding(project_id=project_id, title=title, status=status, severity=severity, details=details)
    session.add(f); session.commit(); session.refresh(f)
    for k, c in evidence:
        session.add(Evidence(finding_id=f.id, kind=k, content=c))
    session.commit()
    return f


def _demo_target_app():
    """Local demo target with intentional behaviors for safe verification."""
    app = FastAPI()
    invoices = {"inv1": {"owner": "userA", "amount": 100}, "inv2": {"owner": "userB", "amount": 200}}
    state = {"balance": 0, "redeemed": False}
    lock = threading.Lock()

    @app.get("/invoices/{inv_id}")
    def get_invoice(inv_id: str, x_user: str = Header(default="anon")):
        inv = invoices.get(inv_id)
        if not inv:
            raise HTTPException(404, "not found")
        # secure behavior: owner-only check
        if inv["owner"] != x_user:
            raise HTTPException(403, "forbidden")
        return {"id": inv_id, **inv}

    @app.post("/redeem")
    def redeem():
        # secure behavior: atomic/idempotent
        with lock:
            if state["redeemed"]:
                return {"ok": False, "reason": "already_redeemed", "balance": state["balance"]}
            state["redeemed"] = True
            state["balance"] += 5000
            return {"ok": True, "balance": state["balance"]}

    @app.post("/graphql")
    def graphql(payload: dict, x_user: str = Header(default="anon")):
        query = payload.get("query", "")
        # demo batching/alias guard
        if query.count("invoice") > 1 or payload.get("batch"):
            raise HTTPException(400, "batching/alias limit exceeded")
        if "inv2" in query and x_user != "userB":
            raise HTTPException(403, "forbidden")
        return {"data": {"invoice": invoices["inv1"] if "inv1" in query else invoices.get("inv2")}}

    @app.get("/profile")
    def profile():
        # secure cache header for private data
        from fastapi import Response
        return Response(content='{"email":"a@b.test"}', media_type="application/json", headers={"Cache-Control": "no-store, private"})

    return app


def run_real_bola_test(session: Session, project_id: int):
    client = TestClient(_demo_target_app())
    own = client.get("/invoices/inv1", headers={"x-user": "userA"})
    other = client.get("/invoices/inv2", headers={"x-user": "userA"})
    status = "PASS" if own.status_code == 200 and other.status_code == 403 else "FAIL"
    details = f"own_status={own.status_code} other_status={other.status_code}"
    return _save(session, project_id, "Real HTTP BOLA test (local target)", status, "high", details, [
        ("request", "GET /invoices/inv1 as userA; GET /invoices/inv2 as userA"),
        ("response", details),
    ])


def run_real_race_test(session: Session, project_id: int):
    client = TestClient(_demo_target_app())
    results = []
    def call():
        r = client.post("/redeem")
        results.append(r.json())
    threads = [threading.Thread(target=call) for _ in range(20)]
    for t in threads: t.start()
    for t in threads: t.join()
    success = sum(1 for r in results if r.get("ok") is True)
    final_balance = max((r.get("balance", 0) for r in results), default=0)
    status = "PASS" if success == 1 and final_balance == 5000 else "FAIL"
    details = f"success_count={success} final_balance={final_balance}"
    return _save(session, project_id, "Real concurrent race/idempotency test (local target)", status, "high", details, [
        ("log", details),
        ("sample_response", str(results[:3])),
    ])


def run_real_cache_test(session: Session, project_id: int):
    client = TestClient(_demo_target_app())
    r = client.get("/profile")
    cc = r.headers.get("cache-control", "")
    status = "PASS" if "no-store" in cc.lower() else "FAIL"
    return _save(session, project_id, "Real HTTP cache-header test (local target)", status, "medium", f"cache-control={cc}", [
        ("response_header", f"Cache-Control: {cc}"),
    ])


def run_real_graphql_test(session: Session, project_id: int):
    client = TestClient(_demo_target_app())
    ok = client.post("/graphql", headers={"x-user": "userA"}, json={"query": "{ invoice(id:\"inv1\") { amount } }"})
    forbidden = client.post("/graphql", headers={"x-user": "userA"}, json={"query": "{ invoice(id:\"inv2\") { amount } }"})
    batched = client.post("/graphql", headers={"x-user": "userA"}, json={"batch": True, "query": "{ invoice(id:\"inv1\") { amount } }"})
    status = "PASS" if ok.status_code == 200 and forbidden.status_code == 403 and batched.status_code == 400 else "FAIL"
    details = f"ok={ok.status_code} forbidden={forbidden.status_code} batched={batched.status_code}"
    return _save(session, project_id, "Real GraphQL auth/batching test (local target)", status, "high", details, [
        ("request", "single authorized query, unauthorized query, batched query"),
        ("response", details),
    ])


def run_all_real_tests(session: Session, project_id: int):
    return [
        run_real_bola_test(session, project_id),
        run_real_race_test(session, project_id),
        run_real_cache_test(session, project_id),
        run_real_graphql_test(session, project_id),
    ]
