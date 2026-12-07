@echo off
REM SPDX-License-Identifier: Apache-2.0
REM QuantumShield AI - Community Alpha RC - UAT DIAGNOSE
REM
REM Collects a SANITIZED diagnostics bundle: container state, image digest,
REM security settings, health report, migration/key status and recent logs.
REM Credentials, KEKs, DEKs, private keys and canaries are stripped, and the
REM bundle is only written if the redaction check passes.

setlocal
cd /d "%~dp0"

echo Collecting diagnostics (this does not modify the environment)...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uat.ps1" -Action diagnose
if errorlevel 1 goto :failed

echo.
echo The bundle is in the diagnostics\ folder.
echo You can attach it to a bug report.
echo.
pause
exit /b 0

:failed
echo.
echo **********************************************************
echo  DIAGNOSE FAILED
echo.
echo  If the message says the redaction check failed, the bundle
echo  was deliberately NOT written. Report that message as-is.
echo **********************************************************
echo.
pause
exit /b 1
