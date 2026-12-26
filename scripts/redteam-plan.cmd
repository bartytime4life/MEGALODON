@echo off
setlocal
rem Plan a MEGALODON red-team detection exercise against your already-declared lab and print the owner runbook.
rem This sends no packet. Running the printed lab_runner execute on each lab host stays your own, per-host step.
rem   scripts\redteam-plan.cmd --catalog C.sqlite3 --lab LAB.json
cd /d "%~dp0.." || exit /b 2
python tools\redteam_exercise.py plan %*
exit /b %ERRORLEVEL%
