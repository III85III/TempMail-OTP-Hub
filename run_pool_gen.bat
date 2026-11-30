@echo off
setlocal
cd /d "%~dp0"
title MailPulse (Pool-Gen) - III85III
color 0b

echo ==============================================================================
echo       MailPulse (Pool-Gen) - Disposable Mail ^& Live OTP Hub
echo ==============================================================================
echo.
echo [*] Working Directory : %CD%
echo [*] Web Dashboard URL : http://127.0.0.1:8585
echo ------------------------------------------------------------------------------
echo.

if not exist "pool-gen.exe" (
    echo [*] Building pool-gen.exe from source...
    go build -o pool-gen.exe .
    if errorlevel 1 (
        echo [!] Build failed. Make sure Go 1.22+ is installed.
        pause
        exit /b 1
    )
)

echo [*] Launching MailPulse Web Dashboard...
echo [*] Press Ctrl+C in this window when you wish to close the server.
echo.

pool-gen.exe -port 8585

pause
