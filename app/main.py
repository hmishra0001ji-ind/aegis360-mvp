from fastapi import FastAPI, Depends
from sqlmodel import Session, select
from pydantic import BaseModel
from .db import init_db, get_session
from .models import Project, Invariant, Finding, Evidence
from .gate import gate_decision, authorize_owner_only

app = FastAPI(title="Aegis-360 MVP", version="0.1.0")


@app.on_event("startup")
def on_startup():
    init_db()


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
    return {"ok": True, "service": "aegis360-mvp"}


@app.post("/projects")
def create_project(payload: ProjectIn, session: Session = Depends(get_session)):
    obj = Project(**payload.model_dump())
    session.add(obj)
    session.commit()
    session.refresh(obj)
    return obj


@app.get("/projects")
def list_projects(session: Session = Depends(get_session)):
    return session.exec(select(Project)).all()


@app.post("/invariants")
def create_invariant(payload: InvariantIn, session: Session = Depends(get_session)):
    obj = Invariant(**payload.model_dump())
    session.add(obj)
    session.commit()
    session.refresh(obj)
    return obj


@app.get("/invariants")
def list_invariants(project_id: int | None = None, session: Session = Depends(get_session)):
    q = select(Invariant)
    if project_id is not None:
        q = q.where(Invariant.project_id == project_id)
    return session.exec(q).all()


@app.post("/findings")
def create_finding(payload: FindingIn, session: Session = Depends(get_session)):
    if payload.status not in {"PASS", "FAIL", "UNKNOWN"}:
        return {"error": "status must be PASS, FAIL, or UNKNOWN"}
    obj = Finding(**payload.model_dump())
    session.add(obj)
    session.commit()
    session.refresh(obj)
    return obj


@app.get("/findings")
def list_findings(project_id: int | None = None, session: Session = Depends(get_session)):
    q = select(Finding)
    if project_id is not None:
        q = q.where(Finding.project_id == project_id)
    return session.exec(q).all()


@app.post("/evidence")
def create_evidence(payload: EvidenceIn, session: Session = Depends(get_session)):
    obj = Evidence(**payload.model_dump())
    session.add(obj)
    session.commit()
    session.refresh(obj)
    return obj


@app.post("/gate")
def gate(payload: GateIn):
    # validate statuses
    bad = [s for s in payload.statuses if s not in {"PASS", "FAIL", "UNKNOWN"}]
    if bad:
        return {"decision": "BLOCK", "reason": f"invalid statuses: {bad}"}
    return gate_decision(payload.statuses)


@app.post("/checks/authz-owner")
def check_authz_owner(payload: AuthzCheckIn):
    allowed, reason = authorize_owner_only(payload.actor_user_id, payload.owner_user_id, payload.policy_exists)
    return {"allowed": allowed, "reason": reason, "status": "PASS" if allowed else "FAIL"}
