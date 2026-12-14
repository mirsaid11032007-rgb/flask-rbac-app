from flask import Blueprint, render_template

from .decorators import permission_required
from .extensions import db
from .models import PERM_VIEW_USERS, User

bp = Blueprint("manager", __name__, url_prefix="/manager")


@bp.get("/")
@permission_required(PERM_VIEW_USERS)
def index():
    users = db.session.execute(db.select(User).order_by(User.created_at.desc())).scalars().all()
    return render_template("manager.html", users=users)
