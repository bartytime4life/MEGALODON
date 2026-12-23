@echo off
setlocal
cd /d "%~dp0" || exit /b 2
title MEGALODON setup
if not exist "windows\Install-MEGALODON.ps1" (
  echo Extract the whole MEGALODON folder first, then open this file again.
  pause
  exit /b 2
)
echo.
echo   MEGALODON for Windows 11
echo.
echo   1  App and protection  (Suricata, Npcap, daily rules, Defender blocking)
echo      Windows asks for permission once. Npcap shows its own license.
echo   2  App only            (opens with sample data, changes no protection)
echo   3  Cancel
echo.
choice /c 123 /n /m "Press 1, 2 or 3: "
set "PICK=%ERRORLEVEL%"
if "%PICK%"=="1" set "EXTRA=-EnableProtection"
if "%PICK%"=="2" set "EXTRA="
if not "%PICK%"=="1" if not "%PICK%"=="2" exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "windows\Install-MEGALODON.ps1" %EXTRA%
set "RESULT=%ERRORLEVEL%"
echo.
if "%RESULT%"=="0" (
  echo   Done. Open MEGALODON from the Start menu.
) else (
  echo   Setup did not finish. The message above says why. Your previous copy still works.
  echo   If Windows says the script is not digitally signed: right-click the downloaded ZIP,
  echo   choose Properties, tick Unblock, extract it again and reopen this file.
)
echo.
pause
exit /b %RESULT%
