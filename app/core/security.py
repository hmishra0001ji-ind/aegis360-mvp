from itsdangerous import URLSafeSerializer, BadSignature
from passlib.context import CryptContext
from .config import settings
import secrets

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
serializer = URLSafeSerializer(settings.SECRET_KEY, salt="session")
csrf_serializer = URLSafeSerializer(settings.SECRET_KEY, salt="csrf")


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


def create_csrf_token() -> str:
    return csrf_serializer.dumps({"n": secrets.token_hex(16)})


def verify_csrf_token(token: str | None) -> bool:
    if not token:
        return False
    try:
        data = csrf_serializer.loads(token)
        return bool(data.get("n"))
    except BadSignature:
        return False
