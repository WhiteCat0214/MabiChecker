@echo off
setlocal
cd /d "%~dp0"

:: Close a running MabiChecker.exe so the linker can overwrite it
tasklist /fi "imagename eq MabiChecker.exe" 2>nul | find /i "MabiChecker.exe" >nul
if not errorlevel 1 (
    echo Closing running MabiChecker.exe ...
    taskkill /f /im MabiChecker.exe >nul 2>&1
    timeout /t 1 /nobreak >nul
)

:: Clean PATH so a stray link.exe (e.g. from Git) cannot hijack the MSVC linker
set "PATH=%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;%SystemRoot%\System32\WindowsPowerShell\v1.0\"

:: Locate Visual Studio (2022 editions first, then vswhere for anything newer)
set "VSDEV="
for %%E in (Community Professional Enterprise BuildTools Preview) do if not defined VSDEV if exist "%ProgramFiles%\Microsoft Visual Studio\2022\%%E\Common7\Tools\VsDevCmd.bat" set "VSDEV=%ProgramFiles%\Microsoft Visual Studio\2022\%%E\Common7\Tools\VsDevCmd.bat"
if defined VSDEV goto :havevs
set "VSW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSW%" for /f "usebackq delims=" %%I in (`"%VSW%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDEV=%%I\Common7\Tools\VsDevCmd.bat"
:havevs
if not defined VSDEV goto :novs
if not exist "%VSDEV%" goto :novs

echo Loading Visual Studio x64 C++ environment...
call "%VSDEV%" -arch=x64 -host_arch=x64 >nul

echo [1/2] Compiling resource (MabiChecker.rc)...
rc.exe /nologo MabiChecker.rc
if errorlevel 1 goto :failed

echo [2/2] Compiling MabiChecker.cpp (x64, static runtime, embedded manifest) ...
cl.exe /nologo /O2 /MT /EHsc /W3 /utf-8 /DUNICODE /D_UNICODE MabiChecker.cpp MabiChecker.res /link /OUT:MabiChecker.exe /SUBSYSTEM:WINDOWS /MACHINE:X64 /MANIFEST:EMBED
set "BUILDRC=%ERRORLEVEL%"

:: Remove intermediate files (object file, stray manifest, compiled resource)
del MabiChecker.obj MabiChecker.exe.manifest MabiChecker.exe.embed.manifest MabiChecker.res >nul 2>&1
if not "%BUILDRC%"=="0" goto :failed

echo.
echo [Success] MabiChecker.exe build complete.
pause
exit /b 0

:novs
echo [Error] Visual Studio C++ build tools (Desktop development with C++) not found!
pause
exit /b 1

:failed
echo.
echo [Error] Build failed! Please send the error lines above.
pause
exit /b 1
