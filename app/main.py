from flask import Blueprint, redirect, render_template, url_for
from flask_login import current_user

from .decorators import permission_required
from .models import PERM_VIEW_PROFILE

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("auth.login"))


@bp.get("/dashboard")
@permission_required(PERM_VIEW_PROFILE)
def dashboard():
    return render_template("dashboard.html")
