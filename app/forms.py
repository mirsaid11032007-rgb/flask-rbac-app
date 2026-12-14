import re

from flask_wtf import FlaskForm
from wtforms import EmailField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError


def check_password_strength(password: str) -> str | None:
    """Возвращает текст ошибки или None, если пароль подходит."""
    if len(password) < 8:
        return "Пароль должен быть не короче 8 символов."
    if len(password) > 128:
        return "Пароль слишком длинный (максимум 128 символов)."
    if not re.search(r"[A-Za-zА-Яа-яЁё]", password) or not re.search(r"\d", password):
        return "Пароль должен содержать хотя бы одну букву и одну цифру."
    return None


def _strip(value):
    return value.strip() if isinstance(value, str) else value


class RegisterForm(FlaskForm):
    name = StringField("Имя", filters=[_strip],
                       validators=[DataRequired(message="Введите имя."), Length(max=80)])
    email = EmailField("Email", filters=[_strip],
                       validators=[DataRequired(message="Введите email."),
                                   Email(message="Некорректный email."), Length(max=254)])
    password = PasswordField("Пароль", validators=[DataRequired(message="Введите пароль.")])
    confirm = PasswordField("Повторите пароль",
                            validators=[DataRequired(message="Повторите пароль."),
                                        EqualTo("password", message="Пароли не совпадают.")])
    submit = SubmitField("Создать аккаунт")

    def validate_password(self, field):
        error = check_password_strength(field.data or "")
        if error:
            raise ValidationError(error)


class LoginForm(FlaskForm):
    email = EmailField("Email", filters=[_strip],
                       validators=[DataRequired(message="Введите email."), Length(max=254)])
    password = PasswordField("Пароль",
                             validators=[DataRequired(message="Введите пароль."), Length(max=128)])
    submit = SubmitField("Войти")
