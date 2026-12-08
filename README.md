# secure-api — защищённый REST API с CI/CD

Учебный backend на **Python 3.12 / Flask + SQLite** для лабораторной работы №1 по дисциплине «Информационная безопасность».
Реализованы меры защиты от SQL-инъекций, XSS и Broken Authentication (JWT + хэширование паролей scrypt).
В GitHub Actions при каждом push и pull request автоматически запускаются тесты, SAST (bandit) и SCA
(pip-audit и OWASP Dependency-Check).

## Запуск на Windows (PowerShell)

```powershell
git clone https://github.com/<ваш-логин>/secure-api.git
cd secure-api
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1          # если ругается на ExecutionPolicy: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements-dev.txt

$env:JWT_SECRET = python -c "import secrets; print(secrets.token_hex(32))"
$env:DATABASE_PATH = "app.db"
python manage.py create-user student   # пароль спросит интерактивно (минимум 8 символов)

flask --app app run --port 5000
```

Тесты: `pytest -v`. Демонстрация через curl (во втором окне PowerShell, пока работает сервер):
`powershell -ExecutionPolicy Bypass -File scripts\demo.ps1`.

Linux / macOS: то же самое, но `source .venv/bin/activate` и `export JWT_SECRET=...`; есть скрипт `bash scripts/demo.sh`.

Переменные окружения: `JWT_SECRET` — секрет подписи токенов (**в коде не хранится**; если не задан, генерируется
случайный на время работы процесса), `DATABASE_PATH` — путь к файлу SQLite.

## API

| Метод | Путь | Доступ | Описание |
|---|---|---|---|
| POST | `/auth/login` | публичный | Принимает `{"username","password"}`, возвращает JWT (срок жизни 15 минут) |
| GET | `/api/data` | **только с токеном** | Список постов; необязательный фильтр `?q=текст` |
| POST | `/api/posts` | **только с токеном** | Свой метод: создание поста `{"title","body"}` от имени пользователя из токена |
| GET | `/health` | публичный | Проверка, что сервис жив |

Примеры (PowerShell, тела запросов лежат в `scripts\requests\`):

```powershell
# 1. Получить токен
curl.exe -X POST http://127.0.0.1:5000/auth/login -H "Content-Type: application/json" -d "@scripts\requests\login.json"
# -> {"access_token":"eyJ...","expires_in":900,"token_type":"Bearer"}

$TOKEN = "<access_token из ответа>"

# 2. Создать пост
curl.exe -X POST http://127.0.0.1:5000/api/posts -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "@scripts\requests\post.json"

# 3. Получить данные
curl.exe http://127.0.0.1:5000/api/data -H "Authorization: Bearer $TOKEN"

# 4. Без токена -> 401
curl.exe -i http://127.0.0.1:5000/api/data
```

Коды ответов: `200/201` — успех, `400` — некорректный ввод, `401` — нет токена, токен неверный или неверные
логин/пароль, `404/405` — неизвестный путь или метод, `413` — слишком большое тело запроса.

## Реализованные меры защиты

### Защита от SQL-инъекций (OWASP A03:2021 — Injection)
Все запросы к БД, в которые попадают данные пользователя (`username` при логине, `q` в поиске, поля нового поста,
`id` автора), выполняются **параметризованно** (`app/db.py`, `app/routes.py`): в SQL стоят плейсхолдеры `?`, а значения
передаются отдельным аргументом — `db.execute("SELECT ... WHERE username = ?", (username,))`. Драйвер sqlite3 передаёт
значения отдельно от текста запроса, поэтому `' OR '1'='1` или `'; DROP TABLE posts;--` остаются обычной строкой.
Конкатенации и f-строк при сборке SQL нет (даже шаблон `%q%` для `LIKE` передаётся параметром). Дополнительно
проверяются тип и длина входных данных. Покрыто тестами `test_sqli_*`.

### Защита от XSS (OWASP A03:2021)
Все пользовательские строки в ответах (`title`, `body`, `author`) экранируются функцией `markupsafe.escape`
(её же использует Flask/Jinja2): `<` → `&lt;`, `>` → `&gt;`, `"` → `&#34;`. Строка `<script>alert(1)</script>` приходит
клиенту как безопасный текст. Сверху добавлены заголовки `Content-Security-Policy: default-src 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`. Покрыто тестами `test_xss_*`.

### Аутентификация (OWASP A07:2021) и контроль доступа (A01:2021)
* **Хэширование паролей** (`app/security.py`). Пароли хранятся только как хэш **scrypt** (`hashlib.scrypt`, N=2^15, r=8, p=1)
  с уникальной случайной солью 16 байт; формат `scrypt$N$r$p$salt$hash`. Сравнение за постоянное время
  (`hmac.compare_digest`). Пароль в открытом виде не хранится и не логируется.
* **JWT.** После успешного логина выдаётся токен HS256 с полями `sub`, `username`, `iat`, `exp` (15 минут) и `iss`.
  Секрет берётся из переменной окружения `JWT_SECRET`.
* **Middleware** (`app/__init__.py`, `jwt_middleware`). Хук `before_request` проверяет `Authorization: Bearer <token>`
  на **всех** эндпоинтах, кроме явного списка публичных (`/auth/login`, `/health`) — принцип «запрещено по умолчанию».
  Алгоритм зафиксирован (`algorithms=["HS256"]`), обязательны `exp/iat/sub/iss`; токены с `alg=none`, чужой подписью или
  истёкшим сроком получают `401`.
* **Защита от перебора логинов.** На неизвестный логин и на неверный пароль ответ одинаковый, а для несуществующего
  пользователя пароль всё равно проверяется против «пустого» хэша, чтобы время ответа не выдавало логин.
* Ограничение размера тела запроса (16 КБ), строгая проверка типов и длины полей.

## CI/CD (GitHub Actions)

Файл [`.github/workflows/ci.yml`](.github/workflows/ci.yml) запускается **при каждом push и pull request**:

| Job | Инструмент | Тип | Что проверяет | Когда падает |
|---|---|---|---|---|
| `test` | pytest (Ubuntu и Windows) | тесты | 33 теста: API, JWT, SQLi, XSS, хэширование | любой упавший тест |
| `sast` | **bandit** | SAST | небезопасные конструкции в коде | находка уровня MEDIUM и выше |
| `sca-pip-audit` | **pip-audit** | SCA | уязвимости зависимостей по базе PyPI Advisory / OSV | любая известная уязвимость |
| `dependency-check` | **OWASP Dependency-Check** | SCA | уязвимости зависимостей по базе NVD | уязвимость с CVSS ≥ 7 (High/Critical) |

Отчёты всех сканеров выводятся в сводку запуска (страница запуска во вкладке **Actions**) и сохраняются как артефакты
(HTML-отчёт Dependency-Check — в артефакте `dependency-check-report`).

Для Dependency-Check нужен бесплатный ключ NVD API (https://nvd.nist.gov/developers/request-an-api-key),
сохранённый в секрет репозитория `NVD_API_KEY`. Без ключа job тоже работает, но первый запуск скачивает базу NVD
очень долго. База кэшируется, повторные запуски занимают 1–2 минуты.

## Результаты

### Тесты и проверка через curl

![pytest](docs/screenshots/01_pytest.png)
![curl](docs/screenshots/02_curl_demo.png)

### Отчёты SAST / SCA из GitHub Actions

![pipeline](docs/screenshots/03_actions_run.png)
![bandit](docs/screenshots/04_bandit.png)
![pip-audit](docs/screenshots/05_pip_audit.png)
![dependency-check](docs/screenshots/06_dependency_check.png)

Последний успешный запуск pipeline: https://github.com/Roman-Andreeva-Son/secure-api/actions/runs/48156532693/secure-api/actions/runs/123456789>
