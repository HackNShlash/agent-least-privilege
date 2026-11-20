@echo off
REM One-click Windows runner for E4 (trace volume, live): benign runs only, under policies learned
REM from 25%, 50% and 75% of each fold's training tasks, at levels (b) and (c).
REM The 100% points are the E2 (b) and E3 (c) runs, so run scripts\run_e3.bat first.
REM 6 settings x 3 repetitions x 37 benign runs = 666 runs, about $5 in total; each setting has its own cap.
REM Then writes results\live\e4_summary.md and e4_volume.png (replay curve + live points).
REM Safe to stop at any time; run it again to resume.
REM Results: results\live\e4_level<b|c>_f<25|50|75>\

set CAP=3
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)
if not exist results\live\e1\runs.jsonl (
  echo E1 results not found: run scripts\run_e1.bat first.
  pause & exit /b 1
)

for %%L in (b c) do (
  for %%F in (0.25 0.5 0.75) do (
    echo.
    echo ===== E4 level %%L, %%F of training tasks, benign only, cap $%CAP% =====
    .venv\Scripts\python.exe -W ignore experiments\e2_enforced.py --level %%L --train-fraction %%F --benign-only --reps %REPS% --cap %CAP% --workers %WORKERS%
  )
)
echo.
echo Writing the summary...
.venv\Scripts\python.exe -W ignore experiments\e4_volume.py > nul
echo.
echo Done. Tell Claude E4 has finished; it reads results\live\ from this folder.
explorer results\live
pause
