from typing import Optional
from datetime import datetime
from sqlmodel import SQLModel, Field


class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    email: str = Field(index=True, unique=True)
    password_hash: str
    role: str = "user"  # admin/user
    is_active: bool = True
    created_at: datetime = Field(default_factory=datetime.utcnow)


class Project(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    owner: str = "security-team"
    owner_user_id: Optional[int] = Field(default=None, index=True)


class Invariant(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(index=True)
    name: str
    rule: str  # e.g. "owner_only_read"
    severity: str = "high"


class Finding(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(index=True)
    invariant_id: Optional[int] = Field(default=None, index=True)
    title: str
    status: str  # PASS/FAIL/UNKNOWN
    severity: str = "high"
    details: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)


class Evidence(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    finding_id: int = Field(index=True)
    kind: str  # request/response/log/note
    content: str


class AuditLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: Optional[int] = Field(default=None, index=True)
    action: str
    detail: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)
