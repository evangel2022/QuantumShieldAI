@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - OPEN THE TUI
REM
REM Opens the TUI full-screen in this console. Press 1-6 to switch pages,
REM ? or 6 for Help, and q to quit (Ctrl+C also exits safely).
REM
REM An optional page can be given:  open-tui.cmd gateway

setlocal
cd /d "%~dp0"

set QSHIELD_BIND_ADDR=127.0.0.1:7898

if "%~1"=="" (
    set PAGE=
) else (
    set PAGE=--page=%~1
)

if not exist "bin\qshield-tui.exe" (
    echo **********************************************************************
    echo  bin\qshield-tui.exe is missing.
    echo  This file should have been delivered with the UAT package.
    echo **********************************************************************
    pause
    exit /b 1
)

echo Connecting to the daemon at %QSHIELD_BIND_ADDR% ...
echo Press 1-6 to change page, q to quit.
echo.
timeout /t 2 >nul

".\bin\qshield-tui.exe" %PAGE%
set RC=%ERRORLEVEL%

echo.
if %RC% neq 0 (
    echo **********************************************************************
    echo  The TUI exited with code %RC%.
    echo  If the daemon is not running, start it with start-uat.cmd first.
    echo  Run diagnose-uat.cmd to collect a sanitized report.
    echo **********************************************************************
    pause
)
exit /b %RC%
