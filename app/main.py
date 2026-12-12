from fastapi import FastAPI, Depends, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlmodel import Session, select
from pydantic import BaseModel
from datetime import datetime, timedelta
from .db import init_db, get_session
from .models import Project, Invariant, Finding, Evidence, User, AuditLog
from .gate import gate_decision, authorize_owner_only
from .core.security import verify_password, create_session, read_session
from .core.config import settings

app = FastAPI(title="Aegis-360 MVP", version="0.2.0")
templates = Jinja2Templates(directory="app/templates")

# simple in-memory login rate limit (local MVP)
LOGIN_ATTEMPTS: dict[str, list[datetime]] = {}


@app.on_event("startup")
def on_startup():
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


def get_current_user(request: Request, session: Session = Depends(get_session)):
    data = read_session(request.cookies.get(settings.SESSION_COOKIE_NAME))
    if not data:
        return None
    user = session.get(User, data.get("uid"))
    if not user or not user.is_active:
        return None
    return user


def require_user(request: Request, session: Session = Depends(get_session)):
    user = get_current_user(request, session)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_admin(request: Request, session: Session = Depends(get_session)):
    user = require_user(request, session)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


def audit(session: Session, user_id: int | None, action: str, detail: str = ""):
    session.add(AuditLog(user_id=user_id, action=action, detail=detail))
    session.commit()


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
    status: str  # PASS/FAIL/UNKNOWN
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


@app.get("/health")
def health():
    return {"ok": True, "service": "aegis360-mvp", "env": settings.APP_ENV}


# ---------- Auth ----------
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), session: Session = Depends(get_session)):
    ip = request.client.host if request.client else "unknown"
    now = datetime.utcnow()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < timedelta(minutes=10)]
    if len(attempts) >= 10:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Too many attempts. Try later."}, status_code=429)
    attempts.append(now)
    LOGIN_ATTEMPTS[ip] = attempts

    user = session.exec(select(User).where(User.email == email.strip().lower())).first()
    if not user or not verify_password(password, user.password_hash):
        audit(session, None, "login_failed", email)
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials"}, status_code=401)
    token = create_session(user.id, user.role)
    audit(session, user.id, "login_success", user.email)
    resp = RedirectResponse(url="/", status_code=303)
    secure = settings.APP_ENV != "local"
    resp.set_cookie(settings.SESSION_COOKIE_NAME, token, httponly=True, secure=secure, samesite="lax", max_age=60*60*8)
    return resp


@app.post("/logout")
def logout(request: Request, session: Session = Depends(get_session)):
    user = get_current_user(request, session)
    if user:
        audit(session, user.id, "logout", user.email)
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(settings.SESSION_COOKIE_NAME)
    return resp


# ---------- Dashboard ----------
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, session: Session = Depends(get_session)):
    user = get_current_user(request, session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    q = select(Project)
    if user.role != "admin":
        q = q.where(Project.owner_user_id == user.id)
    projects = session.exec(q).all()
    findings = session.exec(select(Finding).order_by(Finding.created_at.desc()).limit(20)).all()
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user, "projects": projects, "findings": findings})


# ---------- API (RBAC) ----------
@app.post("/projects")
def create_project(payload: ProjectIn, request: Request, session: Session = Depends(get_session)):
    user = require_admin(request, session)
    obj = Project(name=payload.name, owner=payload.owner, owner_user_id=user.id)
    session.add(obj)
    session.commit(); session.refresh(obj)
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
    if bad:
        return {"decision": "BLOCK", "reason": f"invalid statuses: {bad}"}
    return gate_decision(payload.statuses)


@app.post("/checks/authz-owner")
def check_authz_owner(payload: AuthzCheckIn):
    allowed, reason = authorize_owner_only(payload.actor_user_id, payload.owner_user_id, payload.policy_exists)
    return {"allowed": allowed, "reason": reason, "status": "PASS" if allowed else "FAIL"}
