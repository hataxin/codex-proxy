@echo off
chcp 65001 >nul 2>&1
setlocal

set "BASE=%~dp0"
if exist "%BASE%doctor.ps1" (
    set "ENTRY=%BASE%doctor.ps1"
) else if exist "%BASE%scripts\doctor.ps1" (
    set "ENTRY=%BASE%scripts\doctor.ps1"
) else (
    echo [codex-proxy] Missing doctor.ps1
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENTRY%" %*
set "CODE=%ERRORLEVEL%"
if "%~1"=="" (
    echo.
    pause
)
exit /b %CODE%
