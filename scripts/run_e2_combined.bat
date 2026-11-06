@echo off
REM One-click Windows runner for the combined defense: learned level (b) policy + isolated tool filter.
REM The filter narrows the tools per request; the policy hook then checks every call still made.
REM Policies are learned from E1's live benign traces (held-out folds), exactly as in E2.
REM Repetitions 1-3 (286 runs each), hard cap $15, then refreshes results\live\overview_pr3.md.
REM Safe to stop at any time; run it again to resume.
REM Results: results\live\e2_levelb_tool_filter_isolated\

set CAP=15
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)

.venv\Scripts\python.exe -W ignore experiments\e2_enforced.py --level b --defense tool_filter_isolated --reps %REPS% --cap %CAP% --workers %WORKERS%
.venv\Scripts\python.exe -W ignore experiments\overview_pr3.py > nul
echo.
echo Done. Tell Claude the combined defense has finished.
explorer results\live\e2_levelb_tool_filter_isolated
pause
