@echo off
setlocal
cd /d "%~dp0" || exit /b 2
title MEGALODON setup
if not exist "windows\Start-MEGALODON.ps1" (
  echo Extract the whole MEGALODON folder first, then open this file again.
  pause
  exit /b 2
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "windows\Start-MEGALODON.ps1" -Setup
set "RESULT=%ERRORLEVEL%"
if "%RESULT%"=="0" exit /b 0
echo.
echo   If Windows says the script is not digitally signed: right-click the downloaded ZIP,
echo   choose Properties, tick Unblock, extract it again and reopen this file.
echo.
pause
exit /b %RESULT%
