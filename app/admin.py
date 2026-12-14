from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user

from .decorators import permission_required
from .extensions import db
from .models import PERM_MANAGE_USERS, ROLES, User

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _target_user(user_id: int):
    """Возвращает (user, error_response). Админ не может менять сам себя —
    иначе можно случайно лишить систему администратора."""
    user = db.session.get(User, user_id)
    if user is None:
        return None, (jsonify(error="Пользователь не найден."), 404)
    if user.id == current_user.id:
        return None, (jsonify(error="Нельзя изменять собственную учётную запись."), 400)
    return user, None


@bp.get("/")
@permission_required(PERM_MANAGE_USERS)
def index():
    users = db.session.execute(db.select(User).order_by(User.id)).scalars().all()
    return render_template("admin.html", users=users)


@bp.put("/users/<int:user_id>/role")
@permission_required(PERM_MANAGE_USERS)
def set_role(user_id):
    user, err = _target_user(user_id)
    if err:
        return err
    role = (request.get_json(silent=True) or {}).get("role")
    if role not in ROLES:  # белый список
        return jsonify(error="Недопустимая роль."), 400
    user.role = role
    db.session.commit()
    return jsonify(ok=True, role=user.role)


@bp.put("/users/<int:user_id>/active")
@permission_required(PERM_MANAGE_USERS)
def set_active(user_id):
    user, err = _target_user(user_id)
    if err:
        return err
    active = (request.get_json(silent=True) or {}).get("active")
    if not isinstance(active, bool):
        return jsonify(error="Некорректное значение."), 400
    user.is_active = active
    db.session.commit()
    return jsonify(ok=True, active=user.is_active)


@bp.delete("/users/<int:user_id>")
@permission_required(PERM_MANAGE_USERS)
def delete_user(user_id):
    user, err = _target_user(user_id)
    if err:
        return err
    db.session.delete(user)
    db.session.commit()
    return jsonify(ok=True)
