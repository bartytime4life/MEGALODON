@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "drive=%~d0"
if not "%drive:~1,1%"==":" goto missing
cd /d "%~dp0" || goto missing
if not exist ".\MEGALODON-Check.pyz" goto missing
if not exist ".\Review.html" goto missing
for %%V in (3.14 3.13 3.12 3.11 314 313 312 311) do (
  if exist "%LocalAppData%\Python\pythoncore-%%V-64\python.exe" (
    set "runtime=%LocalAppData%\Python\pythoncore-%%V-64\python.exe"
    goto run
  )
  if exist "%LocalAppData%\Programs\Python\Python%%V\python.exe" (
    set "runtime=%LocalAppData%\Programs\Python\Python%%V\python.exe"
    goto run
  )
  if exist "%ProgramFiles%\Python%%V\python.exe" (
    set "runtime=%ProgramFiles%\Python%%V\python.exe"
    goto run
  )
)
echo No supported Python found in common locations.
echo Use an existing CPython 3.11 to 3.14 installation as described in README.txt.
goto stop
:missing
echo Extract the complete kit to a private local folder before starting.
goto stop
:run
"%runtime%" -I -B -S ".\MEGALODON-Check.pyz" --guided
if errorlevel 1 goto stop
pause
exit /b 0
:stop
pause
exit /b 1
