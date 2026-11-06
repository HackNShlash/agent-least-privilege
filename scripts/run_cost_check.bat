@echo off
REM One-click Windows runner for the live two-task cost check (Azure OpenAI gpt-4.1).
REM Creates .venv, installs pinned dependencies, uses .env (or copies Desktop\azure-keys.txt
REM to .env if .env is missing), then runs experiments\cost_check.py with its $2 hard cap.
REM Results: results\live\cost_check.json, ledger_cost_check.jsonl, traces_cost_check.jsonl

setlocal
cd /d "%~dp0\.."

where py >nul 2>nul
if %errorlevel%==0 (set "PY=py -3") else (set "PY=python")
%PY% --version >nul 2>nul
if errorlevel 1 (
  echo Python 3.10+ is not installed or not on PATH. Install it from python.org, tick "Add to PATH", then run this again.
  pause & exit /b 1
)

if not exist .env (
  if exist "%USERPROFILE%\Desktop\azure-keys.txt" (
    copy /y "%USERPROFILE%\Desktop\azure-keys.txt" .env >nul
    echo Copied Desktop\azure-keys.txt to .env
  ) else (
    echo No .env found. Put azure-keys.txt on your Desktop, or save it in this folder as .env, then run this again.
    pause & exit /b 1
  )
)

if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment...
  %PY% -m venv .venv || (echo Could not create .venv & pause & exit /b 1)
)

echo Installing pinned dependencies (first run takes a few minutes)...
.venv\Scripts\python.exe -m pip install -q --upgrade pip
.venv\Scripts\python.exe -m pip install -q -r requirements.txt || (echo Dependency install failed & pause & exit /b 1)

echo Running the live cost check (hard cap $2)...
.venv\Scripts\python.exe -W ignore experiments\cost_check.py
echo.
echo Done. Send the three files in results\live\ back to Claude.
explorer results\live
pause
