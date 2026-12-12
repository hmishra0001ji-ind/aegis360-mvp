import json
from pathlib import Path
from sqlmodel import Session, select
from .real_runners import run_all_real_tests
from .runners import run_bola_demo, run_race_demo, run_cache_demo, run_graphql_demo
from ..models import Finding

MATRIX_PATH = Path("data/test_matrix_120.json")

# map issue IDs to checks we actually execute (local demo or deployed-target)
AUTO_MAP = {
    4: "BOLA/AuthZ check",
    20: "BOLA/AuthZ check",
    21: "BOLA/AuthZ check",
    50: "Race/Idempotency check",
    51: "Race/Idempotency check",
    52: "Race/Idempotency check",
    55: "Race/Idempotency check",
    44: "Cache safety check",
    47: "Cache safety check",
    48: "Cache safety check",
    49: "Cache safety check",
    28: "GraphQL auth/batching check (demo)",
    29: "GraphQL auth/batching check (demo)",
    30: "GraphQL auth/batching check (demo)",
    31: "GraphQL auth/batching check (demo)",
    33: "GraphQL auth/batching check (demo)",
    11: "Deployed protected endpoint auth check",
    12: "Deployed protected endpoint auth check",
    19: "Deployed protected endpoint auth check",
    34: "CSP header present",
    35: "CSP header present",
    36: "HTTPS enforced (base URL)",
    37: "X-Content-Type-Options header",
    38: "CSP header present",
    42: "CORS misconfiguration check",
    43: "Server version leak headers",
    105: "Server version leak headers",
}


def load_matrix():
    return json.loads(MATRIX_PATH.read_text(encoding="utf-8"))


def run_coverage(session: Session, project_id: int, run_local_demo: bool = True):
    matrix = load_matrix()
    results = {}
    if run_local_demo:
        for f in run_all_real_tests(session, project_id):
            results[f.title] = f.status
        for f in [run_bola_demo(session, project_id), run_race_demo(session, project_id), run_cache_demo(session, project_id), run_graphql_demo(session, project_id)]:
            results[f.title] = f.status

    # include latest findings from DB (deployed-target/manual runs too)
    for f in session.exec(select(Finding).where(Finding.project_id == project_id)).all():
        results[f.title] = f.status

    summary = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_RUN": 0}
    out = []
    for item in matrix:
        title = AUTO_MAP.get(item["id"])
        if title and title in results:
            status = results[title]
            evidence = f"Check executed: {title}"
        elif item["mode"] == "auto":
            status = "UNKNOWN"
            evidence = "Auto-check not yet implemented for this specific case; requires target-specific runner"
        else:
            status = "UNKNOWN"
            evidence = "Connector/target config required (tool/scope/env) before real evidence"
        item2 = {**item, "status": status, "evidence": evidence}
        summary[status] = summary.get(status, 0) + 1
        out.append(item2)
    return {"project_id": project_id, "total": len(out), "summary": summary, "items": out}
