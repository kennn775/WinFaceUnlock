#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$Clsid = "{7A3E9C12-4F5B-4D81-9E2A-6C8B1D4E2F90}"
$ProjectDir = Split-Path -Parent $PSScriptRoot
$DllSource = Join-Path $ProjectDir "credential_provider\WinFaceCredentialProvider.dll"
$DllTarget = "$env:SystemRoot\System32\WinFaceCredentialProvider.dll"
$PythonExe = Join-Path $ProjectDir ".venv\Scripts\pythonw.exe"
$ServiceScript = Join-Path $ProjectDir "python\face_service.py"
$GuardScript = Join-Path $ProjectDir "python\presence_guard.py"
$TaskName = "WinFaceUnlockService"
$GuardTaskName = "WinFacePresenceGuard"

Write-Host "=== Cai dat WinFaceUnlock Credential Provider ===" -ForegroundColor Cyan

if (-not (Test-Path $DllSource)) {
    throw "Khong tim thay $DllSource. Hay chay credential_provider\build.bat truoc."
}
if (-not (Test-Path $PythonExe)) {
    throw "Khong tim thay $PythonExe. Hay kiem tra moi truong .venv."
}

# 1. Copy DLL to System32
Write-Host "[1/4] Copy WinFaceCredentialProvider.dll vao System32..."
Copy-Item -Path $DllSource -Destination $DllTarget -Force

# 2. Register COM CLSID
Write-Host "[2/4] Dang ky COM CLSID trong Registry..."
$ClsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
$InprocKey = "$ClsidKey\InprocServer32"
New-Item -Path $InprocKey -Force | Out-Null
Set-ItemProperty -Path $ClsidKey -Name "(Default)" -Value "WinFaceCredentialProvider"
Set-ItemProperty -Path $InprocKey -Name "(Default)" -Value "WinFaceCredentialProvider.dll"
Set-ItemProperty -Path $InprocKey -Name "ThreadingModel" -Value "Apartment"

# 3. Register Windows Credential Provider (giu nguyen Password/PIN mac dinh)
Write-Host "[3/4] Dang ky Windows Credential Provider..."
$CpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid"
New-Item -Path $CpKey -Force | Out-Null
Set-ItemProperty -Path $CpKey -Name "(Default)" -Value "WinFaceCredentialProvider"

# 4. Create & start SYSTEM Scheduled Task for background Python face service
Write-Host "[4/4] Tao va khoi chay Background Service ($TaskName) duoi quyen SYSTEM..."
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*face_service.py*" } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$ServiceScript`"" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

# 5. Create & start User-Session Presence Guard (for optional Auto-Lock on Absence)
Write-Host "[5/6] Cai dat Presence Guard ($GuardTaskName) cho tinh nang tu khoa khi roi may..."
Stop-ScheduledTask -TaskName $GuardTaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $GuardTaskName -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*presence_guard.py*" } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$GuardAction = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$GuardScript`"" -WorkingDirectory $ProjectDir
$GuardTrigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$GuardPrincipal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Limited
$GuardSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0)
Register-ScheduledTask -TaskName $GuardTaskName -Action $GuardAction -Trigger $GuardTrigger -Principal $GuardPrincipal -Settings $GuardSettings -Force | Out-Null
Start-ScheduledTask -TaskName $GuardTaskName

# 6. Harden ACL on DPAPI secret & integrity key files
foreach ($SecretName in @("credentials.dat", "email_secret.dat")) {
    $SecretPath = Join-Path $env:ProgramData "WinFaceUnlock\$SecretName"
    if (Test-Path $SecretPath) {
        Write-Host "[6/6] Khoa quyen truy cap $SecretName (chi SYSTEM & Administrators)..."
        icacls $SecretPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
    }
}
$IntegrityKeyPath = Join-Path $env:ProgramData "WinFaceUnlock\integrity.key"
if (Test-Path $IntegrityKeyPath) {
    Write-Host "[6/6] Khoa quyen ghi integrity.key (SYSTEM/Admin full, User chi doc)..."
    icacls $IntegrityKeyPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" "Authenticated Users:(R)" | Out-Null
}

Write-Host ""
Write-Host "HOAN TAT CAI DAT!" -ForegroundColor Green
Write-Host "- Ban co the nhan Win + L de thu man hinh khoa (chon Sign-in options -> Face Unlock)."
Write-Host "- Mat khau / PIN mac dinh cua Windows van hoat dong binh thuong de du phong."
Read-Host "Nhan Enter de dong cua so"
