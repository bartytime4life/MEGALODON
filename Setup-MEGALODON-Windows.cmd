@echo off
setlocal
cd /d "%~dp0" || exit /b 2
title MEGALODON setup
if not exist "windows\Start-MEGALODON.ps1" (
  echo Extract the whole MEGALODON folder first, then open this file again.
  pause
  exit /b 2
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "windows\Start-MEGALODON.ps1" -Setup
set "RESULT=%ERRORLEVEL%"
if "%RESULT%"=="0" exit /b 0
echo.
echo   MEGALODON stopped. Review the message above.
echo   If a signature or policy check failed, stop and contact your administrator.
echo   Leave download protections and execution policy intact.
echo.
pause
exit /b %RESULT%
