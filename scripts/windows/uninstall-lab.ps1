# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Removes everything install-lab.ps1 created: the services, the TPM key (deleted as SYSTEM through a one-shot
# scheduled task), the firewall rules, the account rights and the account mmp-ro (and a profile, if one exists),
# C:\ProgramData\MMP and C:\Program Files\MMP. Run as Administrator. Safe to run twice.
$ErrorActionPreference = 'Continue'
$Bin = 'C:\Program Files\MMP'
$Data = 'C:\ProgramData\MMP'
function Step($m) { Write-Host "== $m" }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }

Step 'stop services'
foreach ($n in 'MMPAgent', 'MMPExecutor') {
    if (Get-Service $n -ErrorAction SilentlyContinue) { Stop-Service $n -Force -ErrorAction SilentlyContinue }
}

Step 'TPM key (as SYSTEM)'
if (Test-Path "$Bin\mmp-executor.exe") {
    $t = 'MMP-uninstall-key-delete'
    & schtasks.exe /Create /TN $t /RU SYSTEM /SC ONCE /ST 00:00 /F /TR "`"$Bin\mmp-executor.exe`" key-delete" | Out-Null
    & schtasks.exe /Run /TN $t | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep 1
        $info = Get-ScheduledTaskInfo -TaskName $t -ErrorAction SilentlyContinue
    } while ($info -and $info.LastTaskResult -eq 267009 -and (Get-Date) -lt $deadline)  # 267009 = running
    Write-Host "key-delete result: $($info.LastTaskResult)"
    & schtasks.exe /Delete /TN $t /F | Out-Null
}

Step 'services'
foreach ($n in 'MMPAgent', 'MMPExecutor') {
    if (Get-Service $n -ErrorAction SilentlyContinue) { & sc.exe delete $n | Out-Null }
}

Step 'firewall rules'
foreach ($r in 'MMP-Executor-Block-Out', 'MMP-Executor-Block-In', 'MMP-RO-Block-Out') {
    Get-NetFirewallRule -Name $r -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

Step 'account mmp-ro'
$u = Get-LocalUser -Name 'mmp-ro' -ErrorAction SilentlyContinue
if ($u) {
    if (Test-Path "$Bin\mmp-executor.exe") { & "$Bin\mmp-executor.exe" lsa-rights --account mmp-ro --revoke-all }
    $sid = $u.SID.Value
    Remove-LocalUser -Name 'mmp-ro'
    Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue | Remove-CimInstance
}

Step 'folders'
foreach ($d in $Data, $Bin) {
    if (Test-Path $d) {
        & takeown.exe /F $d /R /A /D Y | Out-Null
        & icacls.exe $d /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q | Out-Null
        Remove-Item -Recurse -Force $d
    }
}
Write-Host 'MMP lab client removed.'
