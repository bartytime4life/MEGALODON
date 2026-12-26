@echo off
setlocal
rem Record what MEGALODON caught during a planned exercise and report detection coverage. Reaches nothing.
rem   scripts\redteam-score.cmd --catalog C.sqlite3 --exercise EXERCISE_ID --observed FINDINGS.json
cd /d "%~dp0.." || exit /b 2
python tools\redteam_exercise.py score %*
exit /b %ERRORLEVEL%
