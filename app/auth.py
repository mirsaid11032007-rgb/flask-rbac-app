from urllib.parse import urljoin, urlparse

from authlib.integrations.base_client.errors import OAuthError
from flask import (Blueprint, current_app, flash, redirect, render_template,
                   request, session, url_for)
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError

from .extensions import db, limiter, oauth
from .forms import LoginForm, RegisterForm
from .models import ROLE_USER, User, fake_verify

bp = Blueprint("auth", __name__, url_prefix="/auth")

GENERIC_LOGIN_ERROR = "Неверный email или пароль."


def is_safe_next(target: str | None) -> bool:
    """Защита от open redirect: разрешаем только относительные пути на этом же сайте."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    host = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    return test.scheme in ("http", "https") and host.netloc == test.netloc


def start_session(user: User) -> None:
    """Новая сессия после входа (защита от session fixation)."""
    session.clear()
    login_user(user, remember=False)
    session.permanent = True


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.lower()
        exists = db.session.execute(db.select(User).filter_by(email=email)).scalar_one_or_none()
        if exists:
            form.email.errors.append("Этот email уже зарегистрирован.")
        else:
            user = User(email=email, name=form.name.data, role=ROLE_USER)
            user.set_password(form.password.data)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                form.email.errors.append("Этот email уже зарегистрирован.")
            else:
                flash("Аккаунт создан. Теперь войдите.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])  # лимит по IP
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    next_url = request.args.get("next")

    if form.validate_on_submit():
        email = form.email.data.lower()
        user = db.session.execute(db.select(User).filter_by(email=email)).scalar_one_or_none()

        if user is None:
            fake_verify()
            flash(GENERIC_LOGIN_ERROR, "danger")
        elif user.is_locked:
            flash("Слишком много неудачных попыток. Аккаунт временно заблокирован, попробуйте позже.", "danger")
        elif not user.check_password(form.password.data):
            user.register_failed_attempt()  # лимит по аккаунту
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "danger")
        elif not user.is_active:
            flash("Аккаунт отключён администратором.", "danger")
        else:
            user.reset_attempts()
            db.session.commit()
            start_session(user)
            return redirect(next_url if is_safe_next(next_url) else url_for("main.dashboard"))

    return render_template("auth/login.html", form=form, next_url=next_url)


@bp.post("/logout")  # только POST + CSRF-токен
@login_required
def logout():
    logout_user()
    session.clear()
    flash("Вы вышли из аккаунта.", "success")
    return redirect(url_for("auth.login"))


# ---------------- Google OAuth2 ----------------

@bp.get("/google/login")
def google_login():
    if not current_app.config["GOOGLE_ENABLED"]:
        flash("Вход через Google не настроен.", "warning")
        return redirect(url_for("auth.login"))
    redirect_uri = url_for("auth.google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@bp.get("/google/callback")
def google_callback():
    if not current_app.config["GOOGLE_ENABLED"]:
        return redirect(url_for("auth.login"))
    try:
        token = oauth.google.authorize_access_token()  # проверяет state и id_token
    except OAuthError:
        flash("Не удалось войти через Google. Попробуйте ещё раз.", "danger")
        return redirect(url_for("auth.login"))

    info = token.get("userinfo") or oauth.google.userinfo()
    sub = info.get("sub")
    email = (info.get("email") or "").strip().lower()
    if not sub or not email or not info.get("email_verified"):
        flash("Google не подтвердил ваш email.", "danger")
        return redirect(url_for("auth.login"))

    user = db.session.execute(db.select(User).filter_by(google_sub=sub)).scalar_one_or_none()
    if user is None:
        user = db.session.execute(db.select(User).filter_by(email=email)).scalar_one_or_none()
        if user is not None:
            if user.google_sub and user.google_sub != sub:
                flash("Этот email привязан к другому Google-аккаунту.", "danger")
                return redirect(url_for("auth.login"))
            user.google_sub = sub  # привязываем Google к существующему аккаунту
        else:
            user = User(email=email, name=(info.get("name") or email.split("@")[0])[:80],
                        google_sub=sub, role=ROLE_USER)
            db.session.add(user)
        db.session.commit()

    if not user.is_active:
        flash("Аккаунт отключён администратором.", "danger")
        return redirect(url_for("auth.login"))

    start_session(user)
    return redirect(url_for("main.dashboard"))
