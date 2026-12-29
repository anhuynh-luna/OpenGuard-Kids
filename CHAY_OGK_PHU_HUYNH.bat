@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0."

echo ==============================================================
echo   OGK - Khoi dong May Chu Phu Huynh (HTTPS :8443)
echo ==============================================================

set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if exist "%PY_EXE%" goto :have_venv

set "SYS_PY="
set "SYS_ARGS="
where py >nul 2>&1
if %errorlevel% equ 0 (
    py -3 --version >nul 2>&1
    if %errorlevel% equ 0 (
        set "SYS_PY=py"
        set "SYS_ARGS=-3"
        goto :make_venv
    )
)
where python >nul 2>&1
if %errorlevel% equ 0 (
    set "SYS_PY=python"
    goto :make_venv
)

echo [LOI] Chua cai Python 3.11+ tren may nay!
echo Dang mo trang tai Python...
start "" "https://www.python.org/downloads/"
pause
exit /b 1

:make_venv
echo [OGK] Dang tao moi truong ao .venv va cai thu vien (chi lam 1 lan)...
"%SYS_PY%" %SYS_ARGS% -m venv "%~dp0.venv"
if %errorlevel% neq 0 (
    echo [LOI] Khong tao duoc .venv!
    pause
    exit /b 1
)
"%PY_EXE%" -m pip install -q -r "%~dp0server\requirements.txt"
if %errorlevel% neq 0 (
    echo [LOI] Cai thu vien server that bai!
    pause
    exit /b 1
)

:have_venv
if not exist "%~dp0.env" (
    echo [OGK] Dang sinh khoa bao mat .env...
    "%PY_EXE%" -c "import base64, secrets; print('OGK_MASTER_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()); print('OGK_JWT_SECRET=' + secrets.token_urlsafe(48))" > "%~dp0.env"
)

echo [OGK] Dang kiem tra CSDL va nap du lieu mau...
"%PY_EXE%" -m alembic -c server\alembic.ini upgrade head
"%PY_EXE%" -m server.app.services.seed_demo >nul 2>&1

echo [OGK] Dang cap nhat chung chi TLS theo IP mang LAN hien tai...
"%PY_EXE%" server\certs\gen_lab_certs.py

set "LAN_IP=127.0.0.1"
for /f "delims=" %%I in ('.venv\Scripts\python.exe -B -c "from server.certs.gen_lab_certs import detect_lan_ip; print(detect_lan_ip() or '127.0.0.1')"') do set "LAN_IP=%%I"

echo.
echo [OGK] May Phu huynh (tren may nay): https://127.0.0.1:8443/dashboard/login
echo [OGK] Dia chi LAN (cho may Con / dien thoai): https://%LAN_IP%:8443
echo [OGK] Tai khoan demo: phuhuynh@ogk.local / OgkParent#2026!
echo [OGK] Nhan Ctrl+C hoac dong cua so nay de tat Server.
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul && start https://127.0.0.1:8443/dashboard/login"
"%PY_EXE%" -m server.run_tls
if %errorlevel% neq 0 pause
