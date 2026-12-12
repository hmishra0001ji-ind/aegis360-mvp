import os

class Settings:
    APP_ENV = os.getenv("APP_ENV", "local")
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
    SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "aegis_session")
    ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@local.test")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "ChangeMe123!")
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./aegis360.db")

settings = Settings()
