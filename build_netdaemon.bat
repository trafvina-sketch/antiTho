@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0net-daemon"
echo Building Go Multiplexed Net-Daemon...
go build -ldflags="-s -w" -o netdaemon.exe .
if errorlevel 1 (
    echo [ERROR] Build failed. Ensure Go 1.23+ is installed.
    pause
    exit /b 1
)
echo [OK] Built net-daemon\netdaemon.exe successfully.
