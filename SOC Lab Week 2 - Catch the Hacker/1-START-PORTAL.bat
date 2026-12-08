@echo off
title BAU Grade Portal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 portal.py) else (python portal.py)
echo.
pause
