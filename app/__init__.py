import os

from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError

from config import Config

from .extensions import csrf, db, limiter, login_manager, oauth
from .models import ROLE_LABELS, ROLES, User


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    if len(app.config.get("SECRET_KEY", "")) < 32:
        raise RuntimeError(
            "SECRET_KEY не задан или слишком короткий. Укажите его в .env "
            "(см. .env.example, минимум 32 символа)."
        )

    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    oauth.init_app(app)
    login_manager.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message = "Войдите, чтобы открыть эту страницу."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    # --- Google OAuth2 (включается, только если заданы ключи) ---
    app.config["GOOGLE_ENABLED"] = bool(
        app.config["GOOGLE_CLIENT_ID"] and app.config["GOOGLE_CLIENT_SECRET"]
    )
    if app.config["GOOGLE_ENABLED"]:
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile",
                           "code_challenge_method": "S256"},  # PKCE
        )

    # --- Blueprints ---
    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .main import bp as main_bp
    from .manager import bp as manager_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(manager_bp)
    app.register_blueprint(admin_bp)

    from .cli import create_admin
    app.cli.add_command(create_admin)

    # --- Контекст шаблонов ---
    @app.context_processor
    def inject_globals():
        return {
            "ROLES": ROLES,
            "ROLE_LABELS": ROLE_LABELS,
            "google_enabled": app.config["GOOGLE_ENABLED"],
        }

    # --- Заголовки безопасности ---
    @app.after_request
    def set_security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        if app.config["COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # --- Обработка ошибок ---
    def wants_json():
        return request.is_json or request.accept_mimetypes.best == "application/json"

    def error_response(code, title, message):
        if wants_json():
            return jsonify(error=message), code
        return render_template("errors/error.html", code=code, title=title, message=message), code

    @app.errorhandler(CSRFError)
    def handle_csrf(e):
        return error_response(400, "Недействительный CSRF-токен",
                              "Токен защиты формы отсутствует или устарел. Обновите страницу и повторите.")

    @app.errorhandler(403)
    def handle_403(e):
        return error_response(403, "Доступ запрещён", "У вашей роли нет доступа к этому разделу.")

    @app.errorhandler(404)
    def handle_404(e):
        return error_response(404, "Страница не найдена", "Такой страницы не существует.")

    @app.errorhandler(429)
    def handle_429(e):
        return error_response(429, "Слишком много запросов", "Подождите немного и попробуйте снова.")

    with app.app_context():
        db.create_all()

    return app
