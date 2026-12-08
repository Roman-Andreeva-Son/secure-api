# Демонстрация работы API через curl на Windows (PowerShell 5.1 или 7+).
#
# Перед запуском в ОТДЕЛЬНОМ окне терминала должен работать сервер:
#     flask --app app run --port 5000
# и должен быть создан пользователь student с паролем из scripts\requests\login.json:
#     $env:NEW_USER_PASSWORD = "Student-Passw0rd!"; python manage.py create-user student
#
# Запуск из корня проекта:
#     powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
#
# Используется curl.exe (встроен в Windows 10/11). Слово curl без .exe в PowerShell -
# это псевдоним Invoke-WebRequest, поэтому везде явно пишем curl.exe.
# Тела запросов лежат в scripts\requests\*.json, чтобы не мучиться с кавычками в PowerShell.

param([string]$BaseUrl = "http://127.0.0.1:5000")

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$Req = Join-Path $PSScriptRoot "requests"

function Step([string]$Title, [string]$Shown) {
    Write-Host ""
    Write-Host "# $Title" -ForegroundColor Cyan
    Write-Host "> $Shown" -ForegroundColor DarkGray
}

Step "1. GET /api/data без токена -> 401" "curl.exe -s $BaseUrl/api/data"
curl.exe -s -w "`nHTTP %{http_code}`n" "$BaseUrl/api/data"

Step "2. Логин с неверным паролем -> 401" "curl.exe -s -X POST $BaseUrl/auth/login -H 'Content-Type: application/json' -d '@login_wrong.json'"
curl.exe -s -w "`nHTTP %{http_code}`n" -X POST "$BaseUrl/auth/login" -H "Content-Type: application/json" -d "@$Req\login_wrong.json"

Step "3. SQL-инъекция в логине -> 401" "curl.exe -s -X POST $BaseUrl/auth/login -H 'Content-Type: application/json' -d '@login_sqli.json'"
curl.exe -s -w "`nHTTP %{http_code}`n" -X POST "$BaseUrl/auth/login" -H "Content-Type: application/json" -d "@$Req\login_sqli.json"

Step "4. Логин с верным паролем -> 200 и JWT" "curl.exe -s -X POST $BaseUrl/auth/login -H 'Content-Type: application/json' -d '@login.json'"
$resp = curl.exe -s -X POST "$BaseUrl/auth/login" -H "Content-Type: application/json" -d "@$Req\login.json"
Write-Host $resp
$token = ($resp | ConvertFrom-Json).access_token
if (-not $token) {
    Write-Host "Не удалось получить токен. Проверьте, что сервер запущен и пользователь student создан." -ForegroundColor Red
    exit 1
}
$auth = "Authorization: Bearer $token"

Step "5. Создание поста (свой метод POST /api/posts) -> 201" "curl.exe -s -X POST $BaseUrl/api/posts -H 'Authorization: Bearer <token>' -d '@post.json'"
curl.exe -s -w "`nHTTP %{http_code}`n" -X POST "$BaseUrl/api/posts" -H $auth -H "Content-Type: application/json" -d "@$Req\post.json"

Step "6. Пост с XSS-нагрузкой -> 201, HTML экранирован" "curl.exe -s -X POST $BaseUrl/api/posts -H 'Authorization: Bearer <token>' -d '@post_xss.json'"
curl.exe -s -w "`nHTTP %{http_code}`n" -X POST "$BaseUrl/api/posts" -H $auth -H "Content-Type: application/json" -d "@$Req\post_xss.json"

Step "7. GET /api/data с токеном -> 200" "curl.exe -s $BaseUrl/api/data -H 'Authorization: Bearer <token>'"
curl.exe -s -w "`nHTTP %{http_code}`n" "$BaseUrl/api/data" -H $auth

Step "8. SQL-инъекция в поиске ?q= -> 200, 0 записей" "curl.exe -s -G $BaseUrl/api/data --data-urlencode `"q=' OR '1'='1`" -H 'Authorization: Bearer <token>'"
curl.exe -s -w "`nHTTP %{http_code}`n" -G "$BaseUrl/api/data" --data-urlencode "q=' OR '1'='1" -H $auth

Step "9. Поддельный токен (alg=none) -> 401" "curl.exe -s $BaseUrl/api/data -H 'Authorization: Bearer eyJhbGciOiJub25lIn0.e30.'"
curl.exe -s -w "`nHTTP %{http_code}`n" "$BaseUrl/api/data" -H "Authorization: Bearer eyJhbGciOiJub25lIn0.e30."
