@echo off
if /I not "%COMPUTERNAME%"=="ZAKOPW-LAB" exit /b 1
if not exist C:\Lab\guest.marker exit /b 1
cd /d C:\Lab
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0process.ps1"
if errorlevel 1 pause
