@echo off
if /I not "%COMPUTERNAME%"=="ZAKOPW-LAB" exit /b 1
if exist C:\Lab\guest.marker echo stop>C:\Lab\stop.wfp
