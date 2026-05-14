@echo off
title MalTriage Launcher
color 0A
echo.
echo  ================================
echo    MalTriage  v1.0.0  Launcher
echo  ================================
echo.

cd /d "%~dp0"

if not exist ".env" (
    echo  [!] .env missing - run setup.ps1 first
    pause
    exit /b 1
)

echo  [+] Starting backend on http://localhost:5000
start "MalTriage Backend" cmd /k "cd /d "%~dp0" && python -m backend.app"

timeout /t 2 /nobreak >nul

echo  [+] Starting frontend on http://localhost:5173
start "MalTriage Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo.
echo  Services launching in separate windows.
echo  Open: http://localhost:5173
echo.
pause
