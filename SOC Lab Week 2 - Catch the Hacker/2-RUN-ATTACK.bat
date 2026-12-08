@echo off
title EvilBot attack
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 attack.py) else (python attack.py)
echo.
pause
