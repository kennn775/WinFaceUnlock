#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"

$Clsid = "{7A3E9C12-4F5B-4D81-9E2A-6C8B1D4E2F90}"
$DllTarget = "$env:SystemRoot\System32\WinFaceCredentialProvider.dll"
$TaskName = "WinFaceUnlockService"
$GuardTaskName = "WinFacePresenceGuard"

Write-Host "=== Go bo WinFaceUnlock Credential Provider ===" -ForegroundColor Yellow

# 1. Stop & remove Scheduled Tasks
Write-Host "[1/3] Dung va xoa Background Service ($TaskName) & Presence Guard ($GuardTaskName)..."
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Stop-ScheduledTask -TaskName $GuardTaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $GuardTaskName -Confirm:$false -ErrorAction SilentlyContinue

Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*face_service.py*" -or $_.CommandLine -like "*presence_guard.py*" } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

# 2. Remove Registry entries
Write-Host "[2/3] Xoa khoa Registry Credential Provider & CLSID..."
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue

# 3. Remove DLL from System32
Write-Host "[3/3] Xoa WinFaceCredentialProvider.dll khoi System32..."
if (Test-Path $DllTarget) {
    try {
        Remove-Item -Path $DllTarget -Force -ErrorAction Stop
        Write-Host "Da xoa DLL thanh cong." -ForegroundColor Green
    } catch {
        Write-Warning "DLL dang duoc he thong giu. Ban co the xoa sau khi khoi dong lai may (Provider da bi vo hieu hoa khoi Registry)."
    }
}

Write-Host ""
Write-Host "DA GO BO HOAN TOAN!" -ForegroundColor Green
Read-Host "Nhan Enter de dong cua so"
