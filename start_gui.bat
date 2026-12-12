@echo off
:: Automatically request Administrator privileges so the GUI can safely manage
:: ACL-protected files in C:\ProgramData\WinFaceUnlock (DPAPI secrets & config).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~dp0.venv\Scripts\pythonw.exe' -ArgumentList '\"%~dp0python\app_gui.py\"' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0python\app_gui.py"
