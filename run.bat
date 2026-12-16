@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

title ShardsCrypt Launcher

echo ============================================================
echo                    ShardsCrypt Launcher
echo ============================================================
echo.

:: 1. Check if virtual environment already exists and has dependencies
if exist "venv\Scripts\python.exe" (
    venv\Scripts\python.exe -c "import flask, cryptography, zfec" >nul 2>&1
    if !errorlevel! equ 0 (
        echo [*] Virtual environment verified and ready.
        goto RUN_APP
    ) else (
        echo [*] Virtual environment found, installing missing dependencies...
        goto INSTALL_DEPS
    )
)

:: 2. If no venv, try finding a compatible Python version (3.10 to 3.13)
echo [*] Setting up private virtual environment (first run only)...

set "PY_CMD="

for %%C in ("py -3.12" "python3.12" "py -3.11" "python3.11" "py -3.13" "python3.13" "py -3.10" "python3.10") do (
    if not defined PY_CMD (
        %%~C -c "import sys" >nul 2>&1
        if !errorlevel! equ 0 set "PY_CMD=%%~C"
    )
)

if not defined PY_CMD (
    for %%C in ("python" "py") do (
        if not defined PY_CMD (
            %%~C -c "import sys; sys.exit(0 if sys.version_info < (3, 14) else 1)" >nul 2>&1
            if !errorlevel! equ 0 set "PY_CMD=%%~C"
        )
    )
)

if not defined PY_CMD (
    python --version >nul 2>&1 && set "PY_CMD=python"
)

if not defined PY_CMD (
    goto VENV_ERROR
)

echo [*] Initializing virtual environment using: %PY_CMD%
%PY_CMD% -m venv venv
if !errorlevel! neq 0 goto VENV_ERROR

:INSTALL_DEPS
echo.
echo [*] Installing dependencies into virtual environment...
venv\Scripts\python.exe -m pip install -r requirements.txt
if !errorlevel! neq 0 goto PIP_ERROR

:RUN_APP
echo.
echo ============================================================
echo  Starting ShardsCrypt...
echo  Local URL: http://127.0.0.1:5000
echo  Press Ctrl+C to stop the server.
echo ============================================================
echo.

venv\Scripts\python.exe app.py

if !errorlevel! neq 0 (
    echo.
    echo [Notice] ShardsCrypt has stopped.
    pause
)
exit /b 0

:VENV_ERROR
echo.
echo [ERROR] Failed to create virtual environment!
echo Please make sure Python 3.10 to 3.13 is installed.
echo Download: https://www.python.org/downloads/
echo.
pause
exit /b 1

:PIP_ERROR
echo.
echo [ERROR] Failed to install dependencies!
echo Note: zfec requires Python 3.10 to 3.13 on Windows for pre-built wheels.
echo If using Python 3.14 or newer, please install Visual C++ Build Tools or install Python 3.12.
echo.
pause
exit /b 1
