@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - UAT STATUS
REM
REM Shows container state, image digest and the daemon health report.

setlocal
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action status
echo.
pause
exit /b 0
