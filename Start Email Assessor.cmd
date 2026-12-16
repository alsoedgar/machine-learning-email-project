@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHON=.venv\Scripts\python.exe"
if exist "%PYTHON%" goto dependencies
echo Creating a local Python environment...
where py >nul 2>&1
if errorlevel 1 (
    python -m venv .venv
) else (
    py -3.13 -m venv .venv
)
if errorlevel 1 goto failed

:dependencies
fc /b requirements.txt .venv\installed-requirements.txt >nul 2>&1
if not errorlevel 1 goto run
echo Checking dependencies...
"%PYTHON%" -m pip install --disable-pip-version-check -q -r requirements.txt || goto failed
copy /y requirements.txt .venv\installed-requirements.txt >nul

:run
if /i "%~1"=="--setup-only" exit /b 0
echo Starting Email Assessor...
"%PYTHON%" web_app.py %*
if errorlevel 1 goto failed
exit /b 0

:failed
echo Setup or startup failed. Check that Python 3.13 is installed and review the error above.
pause
exit /b 1
