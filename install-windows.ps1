$ErrorActionPreference = "Stop"

$installDir = Join-Path $env:LOCALAPPDATA "DecentralHost"
$exeTarget = Join-Path $installDir "decentralhost.exe"

New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot "decentralhost.exe") -Destination $exeTarget -Force

$action = New-ScheduledTaskAction -Execute $exeTarget -WorkingDirectory $installDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName "DecentralHostNode" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-Process -FilePath $exeTarget -WorkingDirectory $installDir -WindowStyle Hidden

Write-Host "DecentralHost installed to $exeTarget and started in background."
