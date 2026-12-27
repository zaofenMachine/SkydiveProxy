@echo off
setlocal
cd /d "%~dp0"

set "EXE=%~dp0skydive-proxy.exe"
if not exist "%EXE%" set "EXE=%~dp0target\release\skydive-proxy.exe"
if not exist "%EXE%" (
    echo [ERROR] Not found: skydive-proxy.exe
    echo Please build first: cargo build --release --workspace
    pause
    exit /b 1
)

:: Check if already running as Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges ^(UAC^) to start skydive-proxy...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b 0
)

title Skydive Proxy (Per-Process Transparent Proxy - No TUN)
echo Starting skydive-proxy.exe --log-file "%~dp0skydive-proxy.log" %*
"%EXE%" --log-file "%~dp0skydive-proxy.log" %*
echo.
echo skydive-proxy exited with code %errorlevel%.
pause
