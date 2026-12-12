from itsdangerous import URLSafeSerializer, BadSignature
from passlib.context import CryptContext
from .config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
serializer = URLSafeSerializer(settings.SECRET_KEY, salt="session")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_session(user_id: int, role: str) -> str:
    return serializer.dumps({"uid": user_id, "role": role})


def read_session(token: str | None):
    if not token:
        return None
    try:
        return serializer.loads(token)
    except BadSignature:
        return None
