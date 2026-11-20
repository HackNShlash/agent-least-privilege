@echo off
REM One-click Windows runner for E3: learned level (c) policy enforced on the live agent.
REM Levels (a) and (b) of the sweep are the E2 runs already done; this runs level (c) only.
REM Step 1 runs the level (c) hazard tests (no model calls); if a rule fails, it stops before spending.
REM Step 2 runs level (c), repetitions 1-3 (286 runs each, about $7 in total), hard cap CAP (USD).
REM Step 3 writes results\live\e3_summary.md (sweep table, audit, decision rule).
REM Safe to stop at any time; run it again to resume.
REM Results: results\live\e3_levelc\

set CAP=15
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)
if not exist results\live\e2_levelb\runs.jsonl (
  echo E2 level b results not found in results\live\e2_levelb.
  pause & exit /b 1
)

echo ===== Level (c) hazard tests (no model calls) =====
.venv\Scripts\python.exe -W ignore experiments\level_c_check.py > results\live\level_c_check.log 2>&1
if errorlevel 1 (
  echo A level ^(c^) rule failed its hazard test or an engine check failed. Nothing was run.
  echo See results\live\level_c_check.md and tell Claude.
  pause & exit /b 1
)
echo All rules passed. Details: results\live\level_c_check.md

echo.
echo ===== E3 level (c): repetitions %REPS%, cap $%CAP% =====
.venv\Scripts\python.exe -W ignore experiments\e2_enforced.py --level c --reps %REPS% --cap %CAP% --workers %WORKERS%

echo.
echo Writing the summary...
.venv\Scripts\python.exe -W ignore experiments\e3_summary.py > nul
echo.
echo Done. Tell Claude E3 has finished; it reads results\live\ from this folder.
explorer results\live\e3_levelc
pause
