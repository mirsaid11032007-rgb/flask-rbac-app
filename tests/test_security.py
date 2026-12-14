import pytest

from app.extensions import db
from app.models import (MAX_FAILED_ATTEMPTS, PERM_MANAGE_USERS, PERM_VIEW_PROFILE,
                        PERM_VIEW_USERS, ROLE_ADMIN, ROLE_MANAGER, ROLE_USER, User)
from conftest import PASSWORD, get_csrf, login, make_user


# ---------- Аутентификация ----------

def test_password_is_stored_as_argon2_hash_and_role_cannot_be_forged(app, client):
    token = get_csrf(client, "/auth/register")
    r = client.post("/auth/register", data={
        "name": "A", "email": "a@example.com", "password": PASSWORD, "confirm": PASSWORD,
        "csrf_token": token, "role": "admin"})  # попытка выдать себе роль admin
    assert r.status_code == 302
    with app.app_context():
        user = db.session.execute(db.select(User).filter_by(email="a@example.com")).scalar_one()
        assert user.password_hash.startswith("$argon2")
        assert PASSWORD not in user.password_hash
        assert user.role == ROLE_USER


def test_weak_password_is_rejected(app, client):
    token = get_csrf(client, "/auth/register")
    r = client.post("/auth/register", data={
        "name": "A", "email": "b@example.com", "password": "short", "confirm": "short",
        "csrf_token": token})
    assert r.status_code == 200  # форма показана снова, аккаунт не создан
    with app.app_context():
        assert db.session.execute(db.select(User)).first() is None


def test_login_ok_and_cookie_flags(app, client):
    make_user(app, "u@example.com")
    r = login(client, "u@example.com")
    assert r.status_code == 302
    cookies = r.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in c and "SameSite=Lax" in c for c in cookies)


def test_wrong_password_and_unknown_email_give_same_message(app, client):
    make_user(app, "u@example.com")
    a = login(client, "u@example.com", "WrongPass1").get_data(as_text=True)
    b = login(client, "nobody@example.com", "WrongPass1").get_data(as_text=True)
    assert "Неверный email или пароль" in a
    assert "Неверный email или пароль" in b


def test_account_locks_after_repeated_failures(app, client):
    make_user(app, "lock@example.com")
    for _ in range(MAX_FAILED_ATTEMPTS):
        login(client, "lock@example.com", "WrongPass1")
    r = login(client, "lock@example.com", PASSWORD)  # пароль верный, но аккаунт заблокирован
    assert r.status_code == 200
    assert "заблокирован" in r.get_data(as_text=True)


def test_open_redirect_is_blocked(app, client):
    make_user(app, "u@example.com")
    r = login(client, "u@example.com", next_url="//evil.com")
    assert r.status_code == 302
    assert "evil.com" not in r.headers["Location"]


def test_safe_next_is_followed(app, client):
    make_user(app, "adm@example.com", ROLE_ADMIN)
    r = login(client, "adm@example.com", next_url="/admin/")
    assert r.headers["Location"].endswith("/admin/")


def test_logout_requires_post_and_csrf(app, client):
    make_user(app, "u@example.com")
    login(client, "u@example.com")
    assert client.get("/auth/logout").status_code == 405
    assert client.post("/auth/logout").status_code == 400          # без токена
    token = get_csrf(client, "/dashboard")
    assert client.post("/auth/logout", data={"csrf_token": token}).status_code == 302
    assert client.get("/dashboard").status_code == 302              # сессия закрыта


def test_security_headers_present(client):
    r = client.get("/auth/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"


# ---------- Авторизация: модель роль -> разрешение ----------

def test_role_permission_mapping():
    assert User(role=ROLE_USER).has_permission(PERM_VIEW_PROFILE)
    assert not User(role=ROLE_USER).has_permission(PERM_VIEW_USERS)
    assert User(role=ROLE_MANAGER).has_permission(PERM_VIEW_USERS)
    assert not User(role=ROLE_MANAGER).has_permission(PERM_MANAGE_USERS)
    assert User(role=ROLE_ADMIN).has_permission(PERM_MANAGE_USERS)
    assert not User(role="unknown").has_permission(PERM_VIEW_PROFILE)


@pytest.mark.parametrize("role,url,expected", [
    (ROLE_USER, "/dashboard", 200),
    (ROLE_USER, "/manager/", 403),
    (ROLE_USER, "/admin/", 403),
    (ROLE_MANAGER, "/manager/", 200),
    (ROLE_MANAGER, "/admin/", 403),
    (ROLE_ADMIN, "/manager/", 200),
    (ROLE_ADMIN, "/admin/", 200),
])
def test_page_access_by_role(app, client, role, url, expected):
    make_user(app, "x@example.com", role)
    login(client, "x@example.com")
    assert client.get(url).status_code == expected


@pytest.mark.parametrize("url", ["/dashboard", "/manager/", "/admin/"])
def test_anonymous_is_redirected_to_login(client, url):
    r = client.get(url)
    assert r.status_code == 302
    assert "/auth/login" in r.headers["Location"]


# ---------- CSRF ----------

def test_login_post_without_csrf_token_is_rejected(app, client):
    make_user(app, "u@example.com")
    r = client.post("/auth/login", data={"email": "u@example.com", "password": PASSWORD})
    assert r.status_code == 400


def test_register_post_with_wrong_csrf_token_is_rejected(client):
    r = client.post("/auth/register", data={
        "name": "A", "email": "c@example.com", "password": PASSWORD, "confirm": PASSWORD,
        "csrf_token": "forged-token"})
    assert r.status_code == 400


def _login_admin_with_target(app, client):
    make_user(app, "admin@example.com", ROLE_ADMIN)
    target_id = make_user(app, "target@example.com", ROLE_USER)
    login(client, "admin@example.com")
    return target_id, get_csrf(client, "/admin/")


def test_delete_without_csrf_header_is_rejected(app, client):
    target_id, token = _login_admin_with_target(app, client)
    assert client.delete(f"/admin/users/{target_id}").status_code == 400
    with app.app_context():
        assert db.session.get(User, target_id) is not None


def test_delete_with_csrf_header_works(app, client):
    target_id, token = _login_admin_with_target(app, client)
    r = client.delete(f"/admin/users/{target_id}", headers={"X-CSRFToken": token})
    assert r.status_code == 200
    with app.app_context():
        assert db.session.get(User, target_id) is None


def test_put_role_without_csrf_header_is_rejected(app, client):
    target_id, token = _login_admin_with_target(app, client)
    r = client.put(f"/admin/users/{target_id}/role", json={"role": "manager"})
    assert r.status_code == 400


# ---------- Авторизация на изменяющих запросах ----------

def test_admin_can_change_role_with_valid_token(app, client):
    target_id, token = _login_admin_with_target(app, client)
    r = client.put(f"/admin/users/{target_id}/role", json={"role": "manager"},
                   headers={"X-CSRFToken": token})
    assert r.status_code == 200
    with app.app_context():
        assert db.session.get(User, target_id).role == ROLE_MANAGER


def test_manager_cannot_change_roles_even_with_valid_csrf_token(app, client):
    make_user(app, "mgr@example.com", ROLE_MANAGER)
    target_id = make_user(app, "target@example.com", ROLE_USER)
    login(client, "mgr@example.com")
    token = get_csrf(client, "/manager/")
    r = client.put(f"/admin/users/{target_id}/role", json={"role": "admin"},
                   headers={"X-CSRFToken": token})
    assert r.status_code == 403
    with app.app_context():
        assert db.session.get(User, target_id).role == ROLE_USER


def test_invalid_role_value_is_rejected(app, client):
    target_id, token = _login_admin_with_target(app, client)
    r = client.put(f"/admin/users/{target_id}/role", json={"role": "superuser"},
                   headers={"X-CSRFToken": token})
    assert r.status_code == 400


def test_admin_cannot_modify_self(app, client):
    admin_id = make_user(app, "admin@example.com", ROLE_ADMIN)
    login(client, "admin@example.com")
    token = get_csrf(client, "/admin/")
    r = client.put(f"/admin/users/{admin_id}/role", json={"role": "user"},
                   headers={"X-CSRFToken": token})
    assert r.status_code == 400
    assert client.delete(f"/admin/users/{admin_id}", headers={"X-CSRFToken": token}).status_code == 400
