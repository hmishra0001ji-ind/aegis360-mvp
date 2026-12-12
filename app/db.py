from sqlmodel import SQLModel, create_engine, Session

engine = create_engine("sqlite:///./aegis360.db", echo=False)


def init_db() -> None:
    SQLModel.metadata.create_all(engine)


def get_session():
    with Session(engine) as session:
        yield session
