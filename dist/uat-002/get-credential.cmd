@echo off
REM SPDX-License-Identifier: Apache-2.0
REM Get a fresh demo credential (UAT ENHANCEMENT-002).
REM
REM The credential is printed to a terminal exactly once and is never written to
REM any log. This script rotates it, starts the daemon attached to a TTY, and
REM shows you the value.

setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo  Get demo credential
echo ============================================================
echo.

if not exist ".env.uat" (
    echo [ERROR] .env.uat not found. Run start-uat.cmd first.
    pause
    exit /b 1
)

set "APPPW="
for /f "usebackq tokens=1,* delims==" %%A in (".env.uat") do (
    if "%%A"=="QSHIELD_APP_PASSWORD" set "APPPW=%%B"
)
if "%APPPW%"=="" (
    echo [ERROR] QSHIELD_APP_PASSWORD missing from .env.uat
    pause
    exit /b 1
)

echo [1/3] Stopping the current daemon ...
docker rm -f qshield-alpha-uat-002-daemon >nul 2>&1

echo [2/3] Starting the daemon with credential rotation ...
docker run -d -t --name qshield-alpha-uat-002-daemon ^
  --network qshield-alpha-uat-002-internal ^
  --user 10001:10001 --read-only --cap-drop ALL ^
  --security-opt no-new-privileges:true ^
  --tmpfs /tmp:size=16m ^
  -e "DATABASE_URL=postgres://qshield_app:%APPPW%@postgres:5432/qshield" ^
  -e QSHIELD_UAT_CREDENTIAL_TTY=1 ^
  -e QSHIELD_UAT_ROTATE_CREDENTIAL=1 ^
  -e QSHIELD_UAT_ALLOW_GATEWAY=1 ^
  -e QSHIELD_KEK_FILE=/run/secrets/qshield-kek ^
  -v qshield-alpha-uat-002-kek:/run/secrets:ro ^
  -v qshield-alpha-uat-002-state:/var/lib/qshield ^
  -p 127.0.0.1:7898:7847 ^
  --restart unless-stopped ^
  qshield/daemon:uat-002 >nul

if errorlevel 1 (
    echo [ERROR] daemon failed to start
    pause
    exit /b 1
)

echo [3/3] Waiting for startup and reading the credential ...
timeout /t 8 >nul

echo.
echo ============================================================
docker logs qshield-alpha-uat-002-daemon 2>&1 | findstr /C:"token :" /C:"agent :"
echo ============================================================
echo.
echo  The long string after "token :" is your credential.
echo  Copy it and paste it into the TUI Gateway page.
echo.
echo  Shown ONCE only. If you lose it, run this script again.
echo ============================================================
echo.
pause
