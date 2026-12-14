from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask_login import UserMixin

from .extensions import db

ROLE_ADMIN = "admin"
ROLE_MANAGER = "manager"
ROLE_USER = "user"
ROLES = (ROLE_ADMIN, ROLE_MANAGER, ROLE_USER)
ROLE_LABELS = {
    ROLE_ADMIN: "Администратор",
    ROLE_MANAGER: "Менеджер",
    ROLE_USER: "Пользователь",
}

# Разрешения (permissions) и их привязка к ролям: пользователь -> роль -> разрешение
PERM_VIEW_PROFILE = "profile:view"
PERM_VIEW_USERS = "users:view"
PERM_MANAGE_USERS = "users:manage"
ROLE_PERMISSIONS = {
    ROLE_USER: frozenset({PERM_VIEW_PROFILE}),
    ROLE_MANAGER: frozenset({PERM_VIEW_PROFILE, PERM_VIEW_USERS}),
    ROLE_ADMIN: frozenset({PERM_VIEW_PROFILE, PERM_VIEW_USERS, PERM_MANAGE_USERS}),
}

MAX_FAILED_ATTEMPTS = 5   # неудачных попыток до блокировки аккаунта
LOCK_MINUTES = 15         # длительность блокировки

ph = PasswordHasher()  # Argon2id с безопасными параметрами по умолчанию
_DUMMY_HASH = ph.hash("dummy-password-for-timing")


def utcnow() -> datetime:
    """Текущее UTC-время без tzinfo (SQLite не хранит часовой пояс)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def fake_verify() -> None:
    """Тратит время как реальная проверка пароля — чтобы нельзя было
    отличить «нет такого email» от «неверный пароль» по времени ответа."""
    try:
        ph.verify(_DUMMY_HASH, "wrong-password")
    except Exception:
        pass


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False, default="")
    password_hash = db.Column(db.String(255), nullable=True)  # None для входа только через Google
    google_sub = db.Column(db.String(64), unique=True, nullable=True)
    role = db.Column(db.String(20), nullable=False, default=ROLE_USER)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    # --- пароль ---
    def set_password(self, password: str) -> None:
        self.password_hash = ph.hash(password)

    def check_password(self, password: str) -> bool:
        if not self.password_hash:
            fake_verify()
            return False
        try:
            ph.verify(self.password_hash, password)
        except (VerificationError, InvalidHashError):
            return False
        if ph.check_needs_rehash(self.password_hash):
            self.password_hash = ph.hash(password)
        return True

    # --- блокировка после неудачных попыток ---
    @property
    def is_locked(self) -> bool:
        return self.locked_until is not None and self.locked_until > utcnow()

    def register_failed_attempt(self) -> None:
        self.failed_attempts = (self.failed_attempts or 0) + 1
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS:
            self.locked_until = utcnow() + timedelta(minutes=LOCK_MINUTES)
            self.failed_attempts = 0

    def reset_attempts(self) -> None:
        self.failed_attempts = 0
        self.locked_until = None

    # --- роли ---
    def has_role(self, *roles: str) -> bool:
        return self.role in roles

    @property
    def permissions(self) -> list:
        return sorted(ROLE_PERMISSIONS.get(self.role, ()))

    def has_permission(self, permission: str) -> bool:
        return permission in ROLE_PERMISSIONS.get(self.role, ())

    @property
    def role_label(self) -> str:
        return ROLE_LABELS.get(self.role, self.role)

    def __repr__(self) -> str:
        return f"<User {self.email} ({self.role})>"
