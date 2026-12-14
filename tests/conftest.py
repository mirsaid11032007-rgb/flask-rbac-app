import re

import pytest

from app import create_app
from app.extensions import db
from app.models import ROLE_USER, User
from config import Config

PASSWORD = "Passw0rd123"


class AppTestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret-key-test-secret-key-1234567890"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATELIMIT_ENABLED = False      # лимит по IP проверяется вручную, блокировка аккаунта — в тестах
    GOOGLE_CLIENT_ID = ""
    GOOGLE_CLIENT_SECRET = ""
    COOKIE_SECURE = False
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False


@pytest.fixture(scope="session")
def app():
    return create_app(AppTestConfig)


@pytest.fixture(autouse=True)
def clean_db(app):
    with app.app_context():
        db.drop_all()
        db.create_all()
    yield


@pytest.fixture
def client(app):
    return app.test_client()


def make_user(app, email, role=ROLE_USER, password=PASSWORD):
    with app.app_context():
        user = User(email=email, name="Test", role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return user.id


def get_csrf(client, url="/auth/login"):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def login(client, email, password=PASSWORD, next_url=None):
    token = get_csrf(client)
    url = "/auth/login" + (f"?next={next_url}" if next_url else "")
    return client.post(url, data={"email": email, "password": password, "csrf_token": token})
