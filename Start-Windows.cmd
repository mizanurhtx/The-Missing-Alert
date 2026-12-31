@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv || python -m venv .venv || goto fail
)
".venv\Scripts\python.exe" -c "import sys; assert sys.version_info >= (3, 11)" || goto fail
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt -c constraints.txt || goto fail
if /i "%~1"=="--check" (
  ".venv\Scripts\python.exe" -m missing_alert check || goto fail
  exit /b 0
)
".venv\Scripts\python.exe" -m missing_alert serve --open || goto fail
exit /b 0
:fail
echo Setup failed. Check Python 3.11-3.13, internet access, and port 8765. See README.md.
if /i not "%~1"=="--check" pause
exit /b 1
