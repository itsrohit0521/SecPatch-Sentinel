@echo off
title SecPatch Sentinel — Patch Operations Simulator
cd /d "%~dp0"
echo ====================================================================
echo   SecPatch Sentinel — Patch Operations Simulator (Demo Mode)
echo ====================================================================
echo.
echo Launching GUI Application...
py main.py 2>NUL || python main.py
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Unable to launch with 'py' or 'python'.
    echo [!] Please ensure Python 3 is installed and added to PATH.
    echo.
    pause
)
