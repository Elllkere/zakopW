@echo off
setlocal
if not defined VSCMD_VER (
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%i\VC\Auxiliary\Build\vcvars64.bat"
  if not defined VSCMD_VER exit /b 1
  if errorlevel 1 exit /b 1
)
if not exist bin\portable-tools mkdir bin\portable-tools
cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /MT /DZAKOPW_PILOT /Fo:bin\portable-tools\wfp-route.obj /Fe:bin\portable-tools\wfp-route.exe installer\wfp-route.cpp advapi32.lib
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /MT /LD /DUNICODE /D_UNICODE /DZAKOPW_PILOT /Fo:bin\portable-tools\ /Fe:bin\portable-tools\zakop-folder.dll installer\folder.cpp installer\driver.cpp
if errorlevel 1 exit /b 1
exit /b 0
