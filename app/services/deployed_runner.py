import httpx
from sqlmodel import Session
from ..models import Finding, Evidence


def _save(session: Session, project_id: int, title: str, status: str, severity: str, details: str, evidence: list[tuple[str, str]]):
    f = Finding(project_id=project_id, title=title, status=status, severity=severity, details=details)
    session.add(f); session.commit(); session.refresh(f)
    for k, c in evidence:
        session.add(Evidence(finding_id=f.id, kind=k, content=c))
    session.commit()
    return f


def run_deployed_target_checks(session: Session, project_id: int, base_url: str, health_path: str = "/", protected_path: str | None = None, public_cache_path: str | None = None, timeout: float = 10.0):
    base = base_url.rstrip('/')
    results = []
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        # health
        try:
            r = client.get(base + health_path)
            status = "PASS" if r.status_code < 500 else "FAIL"
            details = f"GET {health_path} -> {r.status_code}"
            results.append(_save(session, project_id, "Deployed target health check", status, "medium", details, [("request", f"GET {base+health_path}"), ("response", details)]))
        except Exception as e:
            results.append(_save(session, project_id, "Deployed target health check", "FAIL", "high", f"error: {e}", [("error", str(e))]))

        # protected endpoint should deny without auth
        if protected_path:
            try:
                r = client.get(base + protected_path)
                ok = r.status_code in (401, 403)
                status = "PASS" if ok else "FAIL"
                details = f"GET {protected_path} without auth -> {r.status_code} (expected 401/403)"
                results.append(_save(session, project_id, "Deployed protected endpoint auth check", status, "high", details, [("request", f"GET {base+protected_path} no auth"), ("response_status", str(r.status_code))]))
            except Exception as e:
                results.append(_save(session, project_id, "Deployed protected endpoint auth check", "UNKNOWN", "high", f"error: {e}", [("error", str(e))]))

        # cache header check
        path = public_cache_path or health_path
        try:
            r = client.get(base + path)
            cc = r.headers.get("cache-control", "")
            # for demo we only report; PASS if header present, UNKNOWN if missing
            if cc:
                status = "PASS"
                details = f"GET {path} cache-control={cc}"
            else:
                status = "UNKNOWN"
                details = f"GET {path} missing cache-control header"
            results.append(_save(session, project_id, "Deployed cache-header check", status, "medium", details, [("response_header", f"cache-control={cc}")]))
        except Exception as e:
            results.append(_save(session, project_id, "Deployed cache-header check", "UNKNOWN", "medium", f"error: {e}", [("error", str(e))]))
    return results
