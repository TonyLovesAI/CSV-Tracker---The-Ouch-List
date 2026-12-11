@echo off
title The Ouch List - Microsoft Server
cd /d "%~dp0"
start "" "http://localhost:8666/?vendor=msserver"
python ouch_server.py --lookback 168 %*
if errorlevel 1 py ouch_server.py --lookback 168 %*
pause
