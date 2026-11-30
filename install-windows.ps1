$ErrorActionPreference = "Stop"

$exeSource = Join-Path $PSScriptRoot "decentralhost.exe"
if (-not (Test-Path $exeSource)) {
    $fallback = Join-Path $PSScriptRoot "target\release\rust.exe"
    if (Test-Path $fallback) { $exeSource = $fallback }
}
if (-not (Test-Path $exeSource)) {
    throw "Не найден decentralhost.exe рядом со скриптом."
}

$installDir = Join-Path $env:LOCALAPPDATA "DecentralHost"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$exeTarget = Join-Path $installDir "decentralhost.exe"
Copy-Item -Path $exeSource -Destination $exeTarget -Force

$taskName = "DecentralHostNode"
$action = New-ScheduledTaskAction -Execute $exeTarget -WorkingDirectory $installDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-Process -FilePath $exeTarget -WorkingDirectory $installDir -WindowStyle Minimized

Write-Host "DecentralHost установлен в $exeTarget и запущен в фоне."
