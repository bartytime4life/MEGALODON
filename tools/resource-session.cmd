@echo off
setlocal
cd /d "%~dp0" || exit /b 2
echo Diagnostics folder: "%CD%"
for %%F in (resource_session.py measure_process.py) do if not exist "%%F" (
  echo Missing %%F. Extract the full checkout and reopen this launcher from tools.
  pause
  exit /b 2
)
where py.exe >nul 2>nul
if errorlevel 1 (
  python.exe -IB resource_session.py
) else (
  py.exe -3 -IB resource_session.py
)
set "result=%errorlevel%"
if not "%result%"=="0" echo Check Python 3.11 or newer and run as a standard user.
pause
exit /b %result%
