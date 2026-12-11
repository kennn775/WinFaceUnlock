@echo off
setlocal

set "VCVARS="
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
) else if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
)

if "%VCVARS%"=="" (
    echo [ERROR] Could not find Visual Studio 2022 vcvars64.bat
    exit /b 1
)

call "%VCVARS%"
if errorlevel 1 exit /b 1

pushd "%~dp0"
cl.exe /nologo /LD /EHsc /O2 /MT /W3 /utf-8 /DUNICODE /D_UNICODE ^
    dll.cpp provider.cpp credential.cpp ^
    /Fe:WinFaceCredentialProvider.dll ^
    /link /DEF:exports.def credui.lib secur32.lib shlwapi.lib ole32.lib advapi32.lib user32.lib gdi32.lib

set ERR=%ERRORLEVEL%
popd
exit /b %ERR%
