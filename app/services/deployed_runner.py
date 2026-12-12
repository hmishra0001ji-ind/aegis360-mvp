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
            headers = {k.lower(): v for k, v in r.headers.items()}

            # HTTPS
            is_https = base.lower().startswith("https://")
            results.append(_save(session, project_id, "HTTPS enforced (base URL)", "PASS" if is_https else "FAIL", "high", f"base_url_https={is_https}. Fix: enforce HTTPS redirect + HSTS.", [("url", base)]))

            # security headers
            xcto = headers.get("x-content-type-options", "")
            xcto_ok = "nosniff" in xcto.lower()
            results.append(_save(session, project_id, "X-Content-Type-Options header", "PASS" if xcto_ok else "FAIL", "medium", f"x-content-type-options={xcto}. Fix: set X-Content-Type-Options: nosniff.", [("header", str(xcto))]))

            xfo = headers.get("x-frame-options")
            csp = headers.get("content-security-policy", "")
            clickjack = bool(xfo) or ("frame-ancestors" in csp.lower())
            results.append(_save(session, project_id, "Clickjacking protection header", "PASS" if clickjack else "FAIL", "medium", f"x-frame-options={xfo} csp_frame_ancestors={'frame-ancestors' in csp.lower()}. Fix: add X-Frame-Options: DENY or CSP frame-ancestors.", [("header", str(xfo)), ("csp", csp[:200])]))

            hsts = headers.get("strict-transport-security")
            if is_https:
                results.append(_save(session, project_id, "HSTS header (HTTPS)", "PASS" if hsts else "FAIL", "medium", f"hsts={hsts}. Fix: add Strict-Transport-Security header.", [("header", str(hsts))]))
            else:
                results.append(_save(session, project_id, "HSTS header (HTTPS)", "UNKNOWN", "medium", "Target not HTTPS; HSTS not evaluated", [("url", base)]))

            results.append(_save(session, project_id, "CSP header present", "PASS" if csp else "UNKNOWN", "medium", f"csp_present={bool(csp)}", [("csp", csp[:300])]))

            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "")
            cors_bad = acao == "*" and acac.lower() == "true"
            cors_status = "FAIL" if cors_bad else ("PASS" if acao else "UNKNOWN")
            results.append(_save(session, project_id, "CORS misconfiguration check", cors_status, "high", f"acao={acao} acac={acac}", [("acao", acao), ("acac", acac)]))

            server = headers.get("server", "")
            powered = headers.get("x-powered-by", "")
            leak = bool(powered) or any(ch.isdigit() for ch in server)
            status = "FAIL" if leak else ("UNKNOWN" if server else "PASS")
            details = f"server={server} x-powered-by={powered}. Fix: hide version banners."
            results.append(_save(session, project_id, "Server version leak headers", status, "low", details, [("server", server), ("x-powered-by", powered)]))

        except Exception as e:
            results.append(_save(session, project_id, "Deployed target health check", "FAIL", "high", f"error: {e}", [("error", str(e))]))

        # protected endpoint should deny without auth
        if protected_path:
            try:
                r = client.get(base + protected_path)
                if r.status_code in (401, 403):
                    status, details = "PASS", f"GET {protected_path} without auth -> {r.status_code} (protected)"
                elif r.status_code == 404:
                    status, details = "UNKNOWN", f"GET {protected_path} -> 404 (endpoint not found; provide real protected path)"
                elif r.status_code == 200:
                    status, details = "FAIL", f"GET {protected_path} without auth -> 200 (expected 401/403). Fix: enforce auth."
                else:
                    status, details = "UNKNOWN", f"GET {protected_path} without auth -> {r.status_code} (manual review needed)"
                results.append(_save(session, project_id, "Deployed protected endpoint auth check", status, "high", details, [("request", f"GET {base+protected_path} no auth"), ("response_status", str(r.status_code))]))
            except Exception as e:
                results.append(_save(session, project_id, "Deployed protected endpoint auth check", "UNKNOWN", "high", f"error: {e}", [("error", str(e))]))

        # cache header check
        path = public_cache_path or health_path
        try:
            r = client.get(base + path)
            cc = r.headers.get("cache-control", "")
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
