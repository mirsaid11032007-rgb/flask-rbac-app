# Secure App — Flask + SQLite + SQLAlchemy (аутентификация, Google OAuth2, RBAC, CSRF)

## Структура проекта

```
flask-rbac-app/
├── run.py                  # точка входа
├── config.py               # настройки (читает .env)
├── requirements.txt, requirements-dev.txt, pytest.ini
├── REPORT.md               # отчёт: auth/authz, RBAC, OAuth2+PKCE, CSRF, тесты
├── tests/                  # автотесты безопасности (pytest)
├── .env.example            # шаблон секретов
├── .gitignore
└── app/
    ├── __init__.py         # create_app, заголовки безопасности, обработчики ошибок
    ├── extensions.py       # db, login_manager, csrf, limiter, oauth
    ├── models.py           # User, роли, Argon2, блокировка аккаунта
    ├── forms.py            # формы + валидация (email, пароль)
    ├── decorators.py       # @roles_required(...)
    ├── auth.py             # регистрация, вход, выход, Google OAuth2
    ├── main.py             # личный кабинет
    ├── manager.py          # раздел менеджера (manager, admin)
    ├── admin.py            # админ-панель: роли, активность, удаление (PUT/DELETE)
    ├── cli.py              # flask create-admin
    ├── templates/ (base, _macros, dashboard, manager, admin, auth/*, errors/*)
    └── static/ (css/style.css, js/admin.js)
```

## Запуск в PowerShell

```powershell
cd flask-rbac-app

# 1. Виртуальное окружение
python -m venv .venv
# если Activate.ps1 блокируется политикой выполнения:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1

# 2. Зависимости
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Файл .env
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
# вставьте результат в .env после SECRET_KEY=

# 4. Создать первого администратора
flask --app run create-admin

# 5. Запуск
python run.py
```

Откройте **http://127.0.0.1:5000** (именно 127.0.0.1, а не localhost — иначе OAuth-state-cookie не совпадёт).

## Google OAuth2

1. https://console.cloud.google.com → создайте проект (или выберите существующий).
2. **APIs & Services → OAuth consent screen** (в новом интерфейсе — *Google Auth Platform*): тип **External**, укажите название приложения и email. Статус «Testing», в **Test users** добавьте свой Google-аккаунт.
3. **Credentials → Create credentials → OAuth client ID → Web application**.
4. В **Authorized redirect URIs** добавьте точно: `http://127.0.0.1:5000/auth/google/callback`
5. Скопируйте Client ID и Client secret в `.env`:
   ```
   GOOGLE_CLIENT_ID=...apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=...
   ```
6. Перезапустите приложение — на странице входа появится кнопка «Войти через Google».

Для продакшена: HTTPS, `COOKIE_SECURE=true`, redirect URI с вашим доменом.

## Как проверить RBAC

1. Зарегистрируйте двух пользователей через `/auth/register` — они получают роль **user**.
2. Под **user**: откройте `/manager/` и `/admin/` → **403**.
3. Войдите админом (созданным командой `create-admin`), в `/admin/` смените роль второго пользователя на **manager**.
4. Под **manager**: `/manager/` открывается, `/admin/` → **403**.
5. Под **manager** в консоли браузера (F12) — прямой запрос к API админа:
   ```js
   fetch('/admin/users/1/role', {method:'PUT',
     headers:{'X-CSRFToken': document.querySelector('meta[name=csrf-token]').content,
              'Content-Type':'application/json'},
     body: JSON.stringify({role:'admin'})}).then(r => r.status)
   ```
   Ответ **403** — действия защищены по роли, а не только скрыты в интерфейсе.
6. Без входа `/admin/` перенаправляет на страницу входа.

## Как проверить CSRF

1. POST без токена (PowerShell, именно `curl.exe`):
   ```powershell
   curl.exe -i -X POST http://127.0.0.1:5000/auth/login -d "email=a@b.com&password=x1234567"
   ```
   Ответ **400** «Недействительный CSRF-токен».
2. Под админом в консоли браузера удаление без заголовка:
   ```js
   fetch('/admin/users/2', {method:'DELETE'}).then(r => r.status)
   ```
   Ответ **400**. Та же кнопка «Удалить» в панели работает, потому что `admin.js` добавляет заголовок `X-CSRFToken`.
3. В DevTools → Elements удалите скрытое поле `csrf_token` из формы входа и отправьте её — **400**.

## Проверка ограничения попыток входа

- 5 неверных паролей подряд для одного email → аккаунт блокируется на 15 минут.
- Более 10 попыток входа в минуту с одного IP → **429**.

## Автотесты

```powershell
pip install -r requirements-dev.txt
python -m pytest -v
```

Подробное описание модели «роль → разрешение», OAuth2 (state, PKCE) и защиты от CSRF — в `REPORT.md`.
