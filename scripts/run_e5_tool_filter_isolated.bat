@echo off
REM One-click Windows runner for E5, tool filter (isolated): AgentDojo's tool filter with the filter
REM exchange removed from the agent's conversation (our adaptation; see src\alp\defenses.py).
REM Repetitions 1-3 (286 runs each), hard cap $15, then writes the summary and the PR III overview.
REM Safe to stop at any time; run it again to resume.
REM Results: results\live\e5_tool_filter_isolated\  and results\live\overview_pr3.md

set CAP=15
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)

.venv\Scripts\python.exe -W ignore experiments\e1_baseline.py --defense tool_filter_isolated --reps %REPS% --cap %CAP% --workers %WORKERS%
.venv\Scripts\python.exe -W ignore experiments\e1_summary.py --dir results\live\e5_tool_filter_isolated > nul
.venv\Scripts\python.exe -W ignore experiments\overview_pr3.py > nul
echo.
echo Done. Tell Claude the isolated tool filter has finished.
explorer results\live\e5_tool_filter_isolated
pause
