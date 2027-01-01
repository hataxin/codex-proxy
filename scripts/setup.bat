@echo off
setlocal
title Codex-Proxy
chcp 65001 >nul 2>&1

set "BASE=%~dp0"
set "ENTRY="
if exist "%BASE%setup.ps1" set "ENTRY=%BASE%setup.ps1"
if not defined ENTRY if exist "%BASE%scripts\setup.ps1" set "ENTRY=%BASE%scripts\setup.ps1"
if not defined ENTRY (
    echo [codex-proxy] Missing setup.ps1
    pause
    exit /b 1
)

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS%" set "PS=powershell.exe"

"%PS%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%ENTRY%" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" if "%~1"=="" pause
endlocal & exit /b %RC%
