from functools import wraps

from flask import abort
from flask_login import current_user

from .extensions import login_manager


def permission_required(permission: str):
    """Проверка разрешения на каждом эндпоинте.
    Не вошёл -> редирект на /auth/login, разрешения нет -> 403."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if not current_user.has_permission(permission):
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def roles_required(*roles: str):
    """Проверка по роли (оставлена для простых случаев)."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
