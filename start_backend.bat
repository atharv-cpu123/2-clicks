@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -u "frontend\server.py"
) else (
  py -3.11 -u "frontend\server.py"
)
