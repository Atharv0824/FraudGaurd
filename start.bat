@echo off
title FraudGuard Sentinel - Server Launcher
cd /d "%~dp0"

echo ================================================================
echo                   FRAUDGUARD - LOCAL TRIAL SERVER
echo     Real-Time Digital Fraud Reporting & SOC Incident Monitoring
echo ================================================================
echo.

set "PHP_EXE="
if exist "%~dp0..\php\php.exe" set "PHP_EXE=%~dp0..\php\php.exe"
if not defined PHP_EXE if exist "C:\Users\ADMIN\.gemini\antigravity\scratch\php\php.exe" set "PHP_EXE=C:\Users\ADMIN\.gemini\antigravity\scratch\php\php.exe"
if not defined PHP_EXE if exist "C:\xampp\php\php.exe" set "PHP_EXE=C:\xampp\php\php.exe"
if not defined PHP_EXE set "PHP_EXE=php"

echo [1/2] Checking Database and Initializing Schema...
"%PHP_EXE%" database/seed.php
echo.
echo [2/2] Starting PHP Web Server on http://127.0.0.1:8000 ...
echo [INFO] Press Ctrl+C in this window anytime to stop the server.
echo.
start "" http://127.0.0.1:8000/index.php
"%PHP_EXE%" -S 127.0.0.1:8000
pause
