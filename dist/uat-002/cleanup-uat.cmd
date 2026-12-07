@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - CLEANUP
REM
REM Removes ONLY the qshield-alpha-uat-001 resources:
REM   containers, network, all three UAT volumes, the test KEK and .env.uat.
REM
REM It never touches qshield-postgres-data or qshield-state, and it never
REM runs a global docker prune.

setlocal
cd /d "%~dp0"

echo **********************************************************************
echo  This removes ALL UAT test data (database, state and test key).
echo  The protected production volumes are NOT touched.
echo **********************************************************************
echo.
set /p CONFIRM=Type YES to continue:
if /i not "%CONFIRM%"=="YES" (
    echo Cancelled.
    pause
    exit /b 1
)

echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action cleanup
echo.
pause
exit /b 0
