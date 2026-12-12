from fastapi import FastAPI, Depends, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlmodel import Session, select
from pydantic import BaseModel
from datetime import datetime, timedelta
from .db import init_db, get_session
from .models import Project, Invariant, Finding, Evidence, User, AuditLog
from .gate import gate_decision, authorize_owner_only
from .core.security import verify_password, create_session, read_session, create_csrf_token, verify_csrf_token, hash_password
from .core.config import settings
from .services.runners import run_bola_demo, run_race_demo, run_cache_demo, run_graphql_demo
from .services.real_runners import run_all_real_tests
from .services.coverage import run_coverage
from .services.deployed_runner import run_deployed_target_checks

app = FastAPI(title="Aegis-360 MVP", version="0.3.0")
templates = Jinja2Templates(directory="app/templates")
LOGIN_ATTEMPTS: dict[str, list[datetime]] = {}


@app.on_event("startup")
def on_startup():
    init_db()

# ensure DB exists for script/test contexts
init_db()


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    if settings.APP_ENV != "local":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def get_current_user(request: Request, session: Session):
    data = read_session(request.cookies.get(settings.SESSION_COOKIE_NAME))
    if not data:
        return None
    user = session.get(User, data.get("uid"))
    if not user or not user.is_active:
        return None
    return user


def require_user(request: Request, session: Session):
    user = get_current_user(request, session)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_admin(request: Request, session: Session):
    user = require_user(request, session)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


def audit(session: Session, user_id: int | None, action: str, detail: str = ""):
    session.add(AuditLog(user_id=user_id, action=action, detail=detail))
    session.commit()


def csrf_or_400(token: str | None):
    if not verify_csrf_token(token):
        raise HTTPException(status_code=400, detail="Invalid CSRF token")


class ProjectIn(BaseModel):
    name: str
    owner: str = "security-team"


class InvariantIn(BaseModel):
    project_id: int
    name: str
    rule: str
    severity: str = "high"


class FindingIn(BaseModel):
    project_id: int
    invariant_id: int | None = None
    title: str
    status: str
    severity: str = "high"
    details: str = ""


class EvidenceIn(BaseModel):
    finding_id: int
    kind: str
    content: str


class GateIn(BaseModel):
    statuses: list[str]


class AuthzCheckIn(BaseModel):
    actor_user_id: str
    owner_user_id: str
    policy_exists: bool = True


class CiGateIn(BaseModel):
    project_id: int
    version: str = "local"
    min_pass_count: int = 1

class DeployedRunIn(BaseModel):
    project_id: int
    base_url: str
    health_path: str = "/"
    protected_path: str | None = None
    public_cache_path: str | None = None


@app.get("/health")
def health():
    return {"ok": True, "service": "aegis360-mvp", "env": settings.APP_ENV}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None, "csrf_token": create_csrf_token()})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), csrf_token: str = Form(""), session: Session = Depends(get_session)):
    if not verify_csrf_token(csrf_token):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid CSRF token", "csrf_token": create_csrf_token()}, status_code=400)
    ip = request.client.host if request.client else "unknown"
    now = datetime.utcnow()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < timedelta(minutes=10)]
    if len(attempts) >= 10:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Too many attempts. Try later.", "csrf_token": create_csrf_token()}, status_code=429)
    attempts.append(now); LOGIN_ATTEMPTS[ip] = attempts
    user = session.exec(select(User).where(User.email == email.strip().lower())).first()
    if not user or not verify_password(password, user.password_hash):
        audit(session, None, "login_failed", email)
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials", "csrf_token": create_csrf_token()}, status_code=401)
    token = create_session(user.id, user.role)
    audit(session, user.id, "login_success", user.email)
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(settings.SESSION_COOKIE_NAME, token, httponly=True, secure=settings.APP_ENV != "local", samesite="lax", max_age=60*60*8)
    return resp


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form(""), session: Session = Depends(get_session)):
    csrf_or_400(csrf_token)
    user = get_current_user(request, session)
    if user:
        audit(session, user.id, "logout", user.email)
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(settings.SESSION_COOKIE_NAME)
    return resp


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, msg: str | None = None, session: Session = Depends(get_session)):
    user = get_current_user(request, session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    q = select(Project)
    if user.role != "admin":
        q = q.where(Project.owner_user_id == user.id)
    projects = session.exec(q).all()
    findings = session.exec(select(Finding).order_by(Finding.created_at.desc()).limit(20)).all()
    users = session.exec(select(User).order_by(User.created_at.desc())).all() if user.role == "admin" else []
    all_findings = session.exec(select(Finding)).all()
    counts = {
        "PASS": sum(1 for f in all_findings if f.status=="PASS"),
        "FAIL": sum(1 for f in all_findings if f.status=="FAIL"),
        "UNKNOWN": sum(1 for f in all_findings if f.status=="UNKNOWN"),
        "TOTAL": len(all_findings),
    }
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user, "projects": projects, "findings": findings, "users": users, "csrf_token": create_csrf_token(), "msg": msg, "counts": counts})


# ---------- Admin UI actions ----------
@app.post("/admin/projects/create")
def admin_create_project(request: Request, name: str = Form(...), owner: str = Form("security-team"), csrf_token: str = Form(""), session: Session = Depends(get_session)):
    user = require_admin(request, session); csrf_or_400(csrf_token)
    name = name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Project name required")
    obj = Project(name=name, owner=owner.strip() or "security-team", owner_user_id=user.id)
    session.add(obj); session.commit(); session.refresh(obj)
    audit(session, user.id, "project_created", obj.name)
    return RedirectResponse(url="/?msg=Project+created", status_code=303)


@app.post("/admin/users/create")
def admin_create_user(request: Request, email: str = Form(...), password: str = Form(...), role: str = Form("user"), csrf_token: str = Form(""), session: Session = Depends(get_session)):
    user = require_admin(request, session); csrf_or_400(csrf_token)
    email = email.strip().lower()
    if role not in {"admin", "user"}:
        raise HTTPException(status_code=400, detail="Invalid role")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password too short")
    existing = session.exec(select(User).where(User.email == email)).first()
    if existing:
        raise HTTPException(status_code=400, detail="User already exists")
    session.add(User(email=email, password_hash=hash_password(password), role=role))
    session.commit()
    audit(session, user.id, "user_created", f"{email}:{role}")
    return RedirectResponse(url="/?msg=User+created", status_code=303)


@app.post("/admin/run-demo")
def admin_run_demo(request: Request, project_id: int = Form(...), csrf_token: str = Form(""), session: Session = Depends(get_session)):
    user = require_admin(request, session); csrf_or_400(csrf_token)
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    run_bola_demo(session, project_id)
    run_race_demo(session, project_id)
    run_cache_demo(session, project_id)
    run_graphql_demo(session, project_id)
    audit(session, user.id, "demo_run", f"project={project_id}")
    return RedirectResponse(url="/?msg=Demo+runners+completed", status_code=303)

@app.post("/admin/run-real-demo")
def admin_run_real_demo(request: Request, project_id: int = Form(...), csrf_token: str = Form(""), session: Session = Depends(get_session)):
    user = require_admin(request, session); csrf_or_400(csrf_token)
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    run_all_real_tests(session, project_id)
    audit(session, user.id, "real_demo_run", f"project={project_id}")
    return RedirectResponse(url="/?msg=Real+HTTP%2FGraphQL%2FRace+tests+completed", status_code=303)


# ---------- API (RBAC) ----------
@app.post("/projects")
def create_project(payload: ProjectIn, request: Request, session: Session = Depends(get_session)):
    user = require_admin(request, session)
    obj = Project(name=payload.name, owner=payload.owner, owner_user_id=user.id)
    session.add(obj); session.commit(); session.refresh(obj)
    audit(session, user.id, "project_created", obj.name)
    return obj


@app.get("/projects")
def list_projects(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    q = select(Project)
    if user.role != "admin":
        q = q.where(Project.owner_user_id == user.id)
    return session.exec(q).all()


@app.post("/invariants")
def create_invariant(payload: InvariantIn, request: Request, session: Session = Depends(get_session)):
    user = require_admin(request, session)
    obj = Invariant(**payload.model_dump())
    session.add(obj); session.commit(); session.refresh(obj)
    audit(session, user.id, "invariant_created", obj.name)
    return obj


@app.get("/invariants")
def list_invariants(project_id: int | None = None, request: Request = None, session: Session = Depends(get_session)):
    require_user(request, session)
    q = select(Invariant)
    if project_id is not None:
        q = q.where(Invariant.project_id == project_id)
    return session.exec(q).all()


@app.post("/findings")
def create_finding(payload: FindingIn, request: Request, session: Session = Depends(get_session)):
    user = require_admin(request, session)
    if payload.status not in {"PASS", "FAIL", "UNKNOWN"}:
        raise HTTPException(status_code=400, detail="status must be PASS, FAIL, or UNKNOWN")
    obj = Finding(**payload.model_dump())
    session.add(obj); session.commit(); session.refresh(obj)
    audit(session, user.id, "finding_created", f"{obj.status}:{obj.title}")
    return obj


@app.get("/findings")
def list_findings(project_id: int | None = None, request: Request = None, session: Session = Depends(get_session)):
    require_user(request, session)
    q = select(Finding)
    if project_id is not None:
        q = q.where(Finding.project_id == project_id)
    return session.exec(q).all()


@app.post("/evidence")
def create_evidence(payload: EvidenceIn, request: Request, session: Session = Depends(get_session)):
    user = require_admin(request, session)
    obj = Evidence(**payload.model_dump())
    session.add(obj); session.commit(); session.refresh(obj)
    audit(session, user.id, "evidence_added", str(payload.finding_id))
    return obj


@app.post("/gate")
def gate(payload: GateIn):
    bad = [s for s in payload.statuses if s not in {"PASS", "FAIL", "UNKNOWN"}]
    return {"decision": "BLOCK", "reason": f"invalid statuses: {bad}"} if bad else gate_decision(payload.statuses)


@app.post("/checks/authz-owner")
def check_authz_owner(payload: AuthzCheckIn):
    allowed, reason = authorize_owner_only(payload.actor_user_id, payload.owner_user_id, payload.policy_exists)
    return {"allowed": allowed, "reason": reason, "status": "PASS" if allowed else "FAIL"}


# ---------- CI gate + report ----------
@app.post("/ci/gate")
def ci_gate(payload: CiGateIn, session: Session = Depends(get_session)):
    findings = session.exec(select(Finding).where(Finding.project_id == payload.project_id)).all()
    statuses = [f.status for f in findings]
    decision = gate_decision(statuses)
    pass_count = sum(1 for s in statuses if s == "PASS")
    if decision["decision"] == "PASS" and pass_count < payload.min_pass_count:
        decision = {"decision": "BLOCK", "reason": f"not enough PASS findings ({pass_count}/{payload.min_pass_count})"}
    return {"project_id": payload.project_id, "version": payload.version, "statuses": statuses, **decision}

@app.post("/coverage/run")
def coverage_run(project_id: int, request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return run_coverage(session, project_id)

@app.get("/how-to-use")
def how_to_use(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    return templates.TemplateResponse("how_to_use.html", {"request": request, "user": user})

@app.get("/bugs")
def bugs(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    return templates.TemplateResponse("bugs.html", {"request": request, "user": user})


@app.get("/solutions")
def solutions(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    import json
    from pathlib import Path
    data = json.loads(Path('data/solutions_120.json').read_text(encoding='utf-8'))
    q = (request.query_params.get('q') or '').lower().strip()
    status = (request.query_params.get('status') or '').upper().strip()
    if q:
        data = [x for x in data if q in x['title'].lower() or q in x['category'].lower() or q in str(x['id'])]
    if status:
        # no stored status here; keep filter hook
        pass
    return templates.TemplateResponse("solutions.html", {"request": request, "user": user, "items": data, "q": q, "total": len(data), "csrf_token": create_csrf_token()})


@app.post("/admin/run-deployed")
def admin_run_deployed(request: Request, project_id: int = Form(...), base_url: str = Form(...), health_path: str = Form('/'), protected_path: str = Form(''), public_cache_path: str = Form(''), csrf_token: str = Form(''), session: Session = Depends(get_session)):
    user = require_admin(request, session); csrf_or_400(csrf_token)
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    run_deployed_target_checks(session, project_id, base_url.strip(), health_path.strip() or '/', protected_path.strip() or None, public_cache_path.strip() or None)
    audit(session, user.id, "deployed_run", base_url)
    return RedirectResponse(url="/?msg=Deployed+target+checks+completed", status_code=303)

@app.post("/api/run-deployed")
def api_run_deployed(payload: DeployedRunIn, request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    project = session.get(Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    run_deployed_target_checks(session, payload.project_id, payload.base_url, payload.health_path, payload.protected_path, payload.public_cache_path)
    return {"ok": True}


@app.get("/report.json")
def report_json(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    projects = session.exec(select(Project)).all() if user.role == "admin" else session.exec(select(Project).where(Project.owner_user_id == user.id)).all()
    project_ids = [p.id for p in projects]
    findings = session.exec(select(Finding)).all()
    findings = [f for f in findings if f.project_id in project_ids]
    evidence = session.exec(select(Evidence)).all()
    evidence = [e for e in evidence if any(f.id == e.finding_id for f in findings)]
    return JSONResponse({
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "user": {"id": user.id, "email": user.email, "role": user.role},
        "projects": [p.model_dump() for p in projects],
        "findings": [f.model_dump() for f in findings],
        "evidence": [e.model_dump() for e in evidence],
    })

