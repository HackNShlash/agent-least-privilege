@echo off
REM One-click Windows runner for E2: learned least-privilege policy enforced on the live agent.
REM Needs E1 finished first (run_e1.bat): policies are learned from E1's live benign traces,
REM held-out folds. Runs level (b) then level (a), repetitions 1-3 each (286 runs per repetition),
REM then writes results\live\e2_summary.md comparing E1, E2 (a) and E2 (b).
REM Safe to stop at any time; run it again to resume. Each level has its own hard cap (CAP, USD).

set CAP=15
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)
if not exist results\live\e1\runs.jsonl (
  echo E1 results not found: run scripts\run_e1.bat first and let it finish.
  pause & exit /b 1
)

for %%L in (b a) do (
  echo.
  echo ===== E2 level %%L: repetitions %REPS%, cap $%CAP% =====
  .venv\Scripts\python.exe -W ignore experiments\e2_enforced.py --level %%L --reps %REPS% --cap %CAP% --workers %WORKERS%
)
echo.
echo Writing the summary...
.venv\Scripts\python.exe -W ignore experiments\e2_summary.py
echo.
echo Done. Tell Claude E2 has finished; it reads results\live\ from this folder.
explorer results\live
pause
