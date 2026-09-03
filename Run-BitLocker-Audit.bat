@echo off
setlocal
title BitLocker C: Audit Utility

:: Set console code page to UTF-8 to ensure Thai text renders properly
chcp 65001 >nul

:: Check for Administrator privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo.
    echo ========================================================
    echo  Requesting Administrator Privileges...
    echo ========================================================
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd.exe -ArgumentList '/c \"\"%~dpnx0\"\" %*' -Verb RunAs"
    exit /b
)

:: Elevated session starts here
cd /d "%~dp0"

echo ========================================================
echo  Starting BitLocker C: Audit ^& Completion Utility
echo  Directory: %~dp0
echo ========================================================
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BitLocker-C-Audit.ps1" %*

echo.
echo ========================================================
echo  Process completed. Press any key to exit this window.
echo ========================================================
pause >nul
