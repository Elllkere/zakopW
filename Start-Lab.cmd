@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0lab\vm\launch.ps1" %*
if errorlevel 1 pause
