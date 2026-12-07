@echo off
setlocal
cd /d "%~dp0" || exit /b 2
echo MEGALODON Windows core evaluation - native desktop not accepted
py -3.13 -I -B tools\source_evaluation_setup.py
set "RESULT=%ERRORLEVEL%"
echo Setup result: %RESULT%
pause
exit /b %RESULT%
