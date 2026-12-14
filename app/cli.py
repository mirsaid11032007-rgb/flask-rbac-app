import click
from flask.cli import with_appcontext

from .extensions import db
from .forms import check_password_strength
from .models import ROLE_ADMIN, User


@click.command("create-admin")
@click.option("--email", prompt="Email администратора")
@click.option("--name", prompt="Имя", default="Admin")
@click.password_option("--password", prompt="Пароль")
@with_appcontext
def create_admin(email, name, password):
    """Создаёт администратора (или повышает существующего пользователя до admin)."""
    email = email.strip().lower()
    error = check_password_strength(password)
    if error:
        raise click.ClickException(error)

    user = db.session.execute(db.select(User).filter_by(email=email)).scalar_one_or_none()
    if user is None:
        user = User(email=email, name=name.strip()[:80])
        db.session.add(user)
    user.role = ROLE_ADMIN
    user.is_active = True
    user.set_password(password)
    db.session.commit()
    click.echo(f"Готово: {email} теперь администратор.")
