from sqlmodel import SQLModel, create_engine, Session, select
from .core.config import settings
from .core.security import hash_password
from .models import User

engine = create_engine(settings.DATABASE_URL, echo=False, connect_args={"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {})


def init_db() -> None:
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        admin = session.exec(select(User).where(User.email == settings.ADMIN_EMAIL)).first()
        if not admin:
            session.add(User(email=settings.ADMIN_EMAIL, password_hash=hash_password(settings.ADMIN_PASSWORD), role="admin"))
            session.commit()


def get_session():
    with Session(engine) as session:
        yield session
