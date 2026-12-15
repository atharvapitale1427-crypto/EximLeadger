@echo off
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install Node.js LTS and run this file again.
  pause
  exit /b 1
)
start "ExportDesk" cmd /k "node server.js"
timeout /t 2 >nul
start "" http://127.0.0.1:3000
