@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - RESTART HELPERS
REM
REM   restart-uat.cmd daemon      restart the daemon container   (UAT-10)
REM   restart-uat.cmd postgres    restart PostgreSQL only        (UAT-11)
REM   restart-uat.cmd both        restart the database then the daemon
REM
REM Restarting exercises the audit signing key recovery path: after a restart the
REM daemon must reload the SAME persisted key so historical signatures still verify.

setlocal
cd /d "%~dp0"

set WHAT=%~1
if "%WHAT%"=="" set WHAT=daemon

if /i not "%WHAT%"=="daemon" if /i not "%WHAT%"=="postgres" if /i not "%WHAT%"=="both" (
    echo Usage: restart-uat.cmd [daemon^|postgres^|both]
    pause
    exit /b 1
)

echo Restarting: %WHAT%
echo.

if /i "%WHAT%"=="postgres" powershell -NoProfile -ExecutionPolicy Bypass -Command "docker restart qshield-alpha-uat-001-postgres | Out-Null; Write-Host '  postgres restarted'"
if /i "%WHAT%"=="postgres" goto :wait

if /i "%WHAT%"=="both" powershell -NoProfile -ExecutionPolicy Bypass -Command "docker restart qshield-alpha-uat-001-postgres | Out-Null; Write-Host '  postgres restarted'; Start-Sleep -Seconds 10"

powershell -NoProfile -ExecutionPolicy Bypass -Command "docker restart qshield-alpha-uat-001-daemon | Out-Null; Write-Host '  daemon restarted'"

:wait
echo.
echo Waiting for services to become healthy ...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action status

echo.
echo Now verify in the TUI (Audit page) that previous events still show as VERIFIED.
echo Run open-tui.cmd and press 5.
echo.
pause
exit /b 0
