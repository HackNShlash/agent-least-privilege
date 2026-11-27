@echo off
REM One-click Windows runner for the combined defense at level (c): learned level (c) policy + isolated tool filter.
REM The filter narrows the tools per request; the level (c) policy hook then checks every call still made.
REM Same folds, E1 training traces, model, attack and repetitions as every other live variant.
REM Repetitions 1-3 (286 runs each, about $5 in total), hard cap CAP (USD), then writes
REM results\live\combined_summary.md. Safe to stop at any time; run it again to resume.
REM Results: results\live\e3_levelc_tool_filter_isolated\

set CAP=12
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)

.venv\Scripts\python.exe -W ignore experiments\e2_enforced.py --level c --defense tool_filter_isolated --reps %REPS% --cap %CAP% --workers %WORKERS%
echo.
echo Writing the summary...
.venv\Scripts\python.exe -W ignore experiments\combined_analysis.py > nul
echo.
echo Done. Tell Claude the level (c) combined defense has finished.
explorer results\live\e3_levelc_tool_filter_isolated
pause
