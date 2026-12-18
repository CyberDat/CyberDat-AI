# Start Ollama and the C2 worker serve at Windows start without a sign-in, plus the weekly maintenance reboot and the
# boot report. Run by the owner in Windows PowerShell (asks the Windows password of the current account once; the
# password goes only to the Task Scheduler, which stores it - it is never printed or written to a file).
#
#   powershell -ExecutionPolicy Bypass -File install-boot-tasks.ps1            # install / update
#   powershell -ExecutionPolicy Bypass -File install-boot-tasks.ps1 -Rollback  # back to start-at-sign-in
#
# Why a stored password ("run whether the user is signed in or not") and not S4U: the worker secrets live in the
# Credential Manager and DPAPI of this account, which Windows opens only for a logon with the password.
# No auto-logon is configured. Nothing here enables the n8n schedule or the wake task.
param([switch]$Rollback)
$ErrorActionPreference = 'Stop'

$User     = "$env:USERDOMAIN\$env:USERNAME"
$Repo     = Split-Path -Parent $PSScriptRoot
$Py       = Join-Path $env:USERPROFILE '.cyberdat-c2-venv\Scripts\python.exe'
$PyW      = Join-Path $env:USERPROFILE '.cyberdat-c2-venv\Scripts\pythonw.exe'
$Config   = Join-Path $env:LOCALAPPDATA 'CyberDat\content-c2\config.json'
$Logs     = Join-Path $env:LOCALAPPDATA 'CyberDat\content-c2-logs'
$Startup  = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\Ollama.lnk'
$Parked   = Join-Path $env:LOCALAPPDATA 'CyberDat\disabled-startup'
$Serve    = 'CyberDat C2 worker serve'
$OllamaT  = 'CyberDat Ollama'
$RebootT  = 'CyberDat C2 weekly reboot'
$BootT    = 'CyberDat C2 boot report'

function Get-PlainPassword {
    $sec = Read-Host -AsSecureString "Windows password of $User (stored only by the Task Scheduler)"
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

if ($Rollback) {
    foreach ($t in $OllamaT, $RebootT, $BootT) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $t -Confirm:$false; "removed: $t"
        }
    }
    $p = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
    Set-ScheduledTask -TaskName $Serve -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $User) -Principal $p | Out-Null
    "serve: back to start at sign-in"
    $lnk = Join-Path $Parked 'Ollama.lnk'
    if (Test-Path $lnk) { Move-Item $lnk $Startup -Force; "Ollama tray app: back in Startup" }
    exit 0
}

foreach ($f in $Py, $PyW, $Config, (Join-Path $PSScriptRoot 'ollama-serve.cmd')) {
    if (-not (Test-Path $f)) { throw "missing: $f" }
}
New-Item -ItemType Directory -Force $Logs, $Parked | Out-Null
$pw = Get-PlainPassword
try {
    # 1. Ollama at Windows start (the serve task waits for it up to 300 s)
    $a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/d /c "' + (Join-Path $PSScriptRoot 'ollama-serve.cmd') + '"')
    $t = New-ScheduledTaskTrigger -AtStartup
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
         -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $OllamaT -Action $a -Trigger $t -Settings $s -User $User -Password $pw -RunLevel Limited -Force | Out-Null
    "registered: $OllamaT (at start, no sign-in)"

    # 2. serve: same action, now at Windows start without a sign-in, restarted on a crash
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
         -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Set-ScheduledTask -TaskName $Serve -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $s -User $User -Password $pw | Out-Null
    "updated: $Serve (at start, no sign-in; the running instance keeps running)"

    # 3. weekly maintenance reboot: Sunday 04:00, retries 05:00 / 06:00 / 07:00 while work is in flight
    $args3 = '-X utf8 -B -m c2worker reboot-weekly --config "' + $Config + '" --log "' + (Join-Path $Logs 'reboot.log') + '"'
    $a = New-ScheduledTaskAction -Execute $PyW -Argument $args3 -WorkingDirectory $Repo
    $t = '04:00', '05:00', '06:00', '07:00' | ForEach-Object { New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At $_ }
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
         -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $RebootT -Action $a -Trigger $t -Settings $s -User $User -Password $pw -RunLevel Limited -Force | Out-Null
    "registered: $RebootT (Sunday 04:00, retries 05/06/07; no wake from sleep)"

    # 4. boot report to Telegram after every Windows start
    $args4 = '-X utf8 -B -m c2worker boot-report --config "' + $Config + '" --log "' + (Join-Path $Logs 'boot.log') + '"'
    $a = New-ScheduledTaskAction -Execute $PyW -Argument $args4 -WorkingDirectory $Repo
    $t = New-ScheduledTaskTrigger -AtStartup
    $t.Delay = 'PT2M'
    $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
         -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName $BootT -Action $a -Trigger $t -Settings $s -User $User -Password $pw -RunLevel Limited -Force | Out-Null
    "registered: $BootT (2 min after start)"
}
finally { $pw = $null; [GC]::Collect() }

# 5. the Ollama tray app no longer starts at sign-in (it would start a second server and auto-install updates)
if (Test-Path $Startup) { Move-Item $Startup (Join-Path $Parked 'Ollama.lnk') -Force; "Ollama tray app: removed from Startup (kept in $Parked)" }

Get-ScheduledTask -TaskName $OllamaT, $Serve, $RebootT, $BootT |
    Select-Object TaskName, State, @{n = 'Logon'; e = { $_.Principal.LogonType } } | Format-Table -AutoSize
"Done. Ollama keeps running from the tray app until the next reboot; after the reboot it runs from the task."
