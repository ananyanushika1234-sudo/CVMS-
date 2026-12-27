@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv-xe\Scripts\python.exe" (
    py -V:3.12-32 -m venv .venv-xe || goto failed
)
".venv-xe\Scripts\python.exe" -m pip install -r requirements.txt "oracledb==2.5.1" || goto failed
".venv-xe\Scripts\python.exe" -X utf8 setup_xe.py || goto failed
echo Oracle XE setup complete. Start CVMS with run-demo.cmd.
exit /b 0
:failed
echo Setup failed. Check the messages above.
pause
exit /b 1
