@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0lab\vm\voice.ps1" -Resume -Manual %*
if errorlevel 1 pause
