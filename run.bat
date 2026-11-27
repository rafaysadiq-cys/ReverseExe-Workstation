@echo off
title ReverseExe Workstation
cd /d "%~dp0"
set PYTHONPATH=src;%PYTHONPATH%
python app\main.py
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ReverseExe exited with error code %ERRORLEVEL%
    pause
)
