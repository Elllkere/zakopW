@echo off
setlocal
if not exist bin mkdir bin
if not defined VSCMD_VER (
  call "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
  if errorlevel 1 exit /b 1
)
cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /Fo:bin\wfp.obj /Fe:bin\wfp.exe lab\wfp.cpp
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /Fo:bin\wfp-route.obj /Fe:bin\wfp-route.exe lab\wfp-route.cpp
exit /b %errorlevel%
