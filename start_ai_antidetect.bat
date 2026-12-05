@echo off
chcp 65001 >nul
setlocal
set "ROOT=%~dp0"
set "VENV_PY=%ROOT%.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
    echo [ERROR] Khong tim thay .venv tai %VENV_PY%
    pause
    exit /b 1
)
echo Dang khoi dong AI-Native Anti-Detect Browser OS v2.0...
"%VENV_PY%" "%ROOT%desktop-ui\run_desktop.py"
if errorlevel 1 pause
