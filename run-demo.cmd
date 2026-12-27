@echo off
setlocal
cd /d "%~dp0"
if not exist ".cvms-xe-password" goto missing
if not exist ".venv-xe\Scripts\python.exe" goto missing
set "CVMS_DB=oracle"
set "CVMS_ORACLE_USER=CVMS_LAB"
set "CVMS_ORACLE_PASSWORD="
set /p CVMS_ORACLE_PASSWORD=<".cvms-xe-password"
if not defined CVMS_ORACLE_PASSWORD goto missing
set "CVMS_ORACLE_DSN=127.0.0.1:1521/XE"
set "CVMS_ORACLE_THICK=1"
set "CVMS_ORACLE_CLIENT="
".venv-xe\Scripts\python.exe" -X utf8 app.py
if errorlevel 1 pause
exit /b
:missing
echo Run install-xe.cmd first.
pause
exit /b 1
