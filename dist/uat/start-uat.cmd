@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - UAT START
REM
REM Double-click this file to start the isolated UAT stack.
REM No administrator privileges are required.

setlocal
cd /d "%~dp0"

echo ==========================================================
echo  QuantumShield AI - Community Alpha RC - UAT
echo  Starting the isolated test environment...
echo ==========================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action start
if errorlevel 1 goto :failed

echo.
echo ==========================================================
echo  STARTED
echo.
echo  Next steps:
echo    1. Open the TUI      : open-tui.cmd
echo    2. Check status      : status-uat.cmd
echo    3. Follow the guide  : docs\uat\ALPHA-UAT-TEST-CASES.md
echo    4. Stop everything   : stop-uat.cmd
echo ==========================================================
echo.
pause
exit /b 0

:failed
echo.
echo **********************************************************
echo  START FAILED
echo.
echo  Run diagnose-uat.cmd to collect a sanitized report.
echo **********************************************************
echo.
pause
exit /b 1
