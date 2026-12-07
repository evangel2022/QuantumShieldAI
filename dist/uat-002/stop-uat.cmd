@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - UAT STOP
REM
REM Stops the containers but KEEPS the test data, so a later start resumes
REM where you left off (this is what UAT-12 exercises).

setlocal
cd /d "%~dp0"

echo Stopping the QuantumShield AI UAT stack (test data is kept)...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action stop
if errorlevel 1 goto :failed

echo.
echo To remove test data as well, run cleanup-uat.cmd
echo.
pause
exit /b 0

:failed
echo.
echo **********************************************************
echo  STOP FAILED - run diagnose-uat.cmd for details.
echo **********************************************************
echo.
pause
exit /b 1
