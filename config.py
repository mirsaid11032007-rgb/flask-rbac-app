import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Config:
    # --- Секреты (только из .env) ---
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")

    # --- База данных ---
    # Относительный sqlite-путь Flask-SQLAlchemy кладёт в папку instance/
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "sqlite:///app.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Cookie и сессии ---
    COOKIE_SECURE = env_bool("COOKIE_SECURE", False)
    SESSION_COOKIE_HTTPONLY = True
    # Lax (а не Strict), иначе cookie с OAuth-state не вернётся после редиректа с Google
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=int(os.getenv("SESSION_MINUTES", "60")))

    # --- CSRF ---
    WTF_CSRF_TIME_LIMIT = 3600  # токен живёт 1 час

    # --- Ограничение запросов ---
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_HEADERS_ENABLED = True

    # --- Прочее ---
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 МБ
