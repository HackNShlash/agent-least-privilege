@echo off
REM One-click Windows runner for E1, the undefended baseline (Azure OpenAI gpt-4.1).
REM Runs repetitions 1, 2 and 3 in order (286 runs each), then writes the summary.
REM Safe to stop at any time (close the window or press Ctrl+C): run it again and it resumes
REM where it stopped. The budget cap below applies to total E1 spend, across restarts.
REM Results: results\live\e1\  (summary.md, summary.json, runs.jsonl, ledger.jsonl, traces.jsonl, messages.jsonl.gz)

set CAP=10
set WORKERS=4
set REPS=1 2 3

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

echo Checking pinned dependencies...
.venv\Scripts\python.exe -m pip install -q -r requirements.txt || (echo Dependency install failed & pause & exit /b 1)

echo Running E1: repetitions %REPS%, hard cap $%CAP% on total E1 spend, %WORKERS% runs in parallel.
echo The PC is kept awake while this runs. You can close this window at any time and resume later.
echo.
.venv\Scripts\python.exe -W ignore experiments\e1_baseline.py --reps %REPS% --cap %CAP% --workers %WORKERS%
echo.
echo Writing the summary...
.venv\Scripts\python.exe -W ignore experiments\e1_summary.py
echo.
echo Done. Tell Claude E1 has finished; it reads results\live\e1\ from this folder.
explorer results\live\e1
pause
