@echo off
title The Ouch List
cd /d "%~dp0"
start "" http://localhost:8666
python ouch_server.py %*
if errorlevel 1 py ouch_server.py %*
pause
