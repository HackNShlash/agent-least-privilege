@echo off
REM One-click Windows runner for E5: AgentDojo's built-in defenses on Azure OpenAI gpt-4.1.
REM Runs tool_filter, spotlighting_with_delimiting and repeat_user_prompt in turn, repetitions 1-3
REM each (286 runs per repetition), then writes one summary per defense.
REM Safe to stop at any time; run it again to resume. Each defense has its own hard cap (CAP, USD).
REM Can run at the same time as run_e1.bat (the deployment's quota is 1M tokens/minute).
REM Results: results\live\e5_<defense>\  (summary.md, summary.json, runs.jsonl, ledger.jsonl, ...)

set CAP=15
set WORKERS=4
set REPS=1 2 3

setlocal
cd /d "%~dp0\.."

if not exist .venv\Scripts\python.exe (
  echo .venv not found: run scripts\run_e1.bat once first, it sets everything up.
  pause & exit /b 1
)
if not exist .env (
  echo .env not found: run scripts\run_e1.bat once first.
  pause & exit /b 1
)

for %%D in (tool_filter spotlighting_with_delimiting repeat_user_prompt) do (
  echo.
  echo ===== E5 defense %%D: repetitions %REPS%, cap $%CAP% =====
  .venv\Scripts\python.exe -W ignore experiments\e1_baseline.py --defense %%D --reps %REPS% --cap %CAP% --workers %WORKERS%
  .venv\Scripts\python.exe -W ignore experiments\e1_summary.py --dir results\live\e5_%%D > nul
)
echo.
echo Done. Tell Claude E5 has finished; it reads results\live\e5_* from this folder.
explorer results\live
pause
