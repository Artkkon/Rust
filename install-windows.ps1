param(
    [string]$NodeBinary = (Join-Path $PSScriptRoot "decentralhost.exe"),
    [string]$DesktopBinary = (Join-Path $PSScriptRoot "decentralhost-desktop.exe")
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $NodeBinary -PathType Leaf)) {
    $fallback = Join-Path $PSScriptRoot "rust.exe"
    if (Test-Path -LiteralPath $fallback -PathType Leaf) {
        $NodeBinary = $fallback
    } else {
        throw "Node binary not found. Pass -NodeBinary or place decentralhost.exe / rust.exe next to this installer."
    }
}
if (-not (Test-Path -LiteralPath $DesktopBinary -PathType Leaf)) {
    throw "Desktop binary not found. Build desktop/src-tauri and pass -DesktopBinary."
}

$installDir = Join-Path $env:LOCALAPPDATA "Programs\DecentralHost"
$nodeTarget = Join-Path $installDir "decentralhost.exe"
$desktopTarget = Join-Path $installDir "DecentralHost.exe"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item -LiteralPath $NodeBinary -Destination $nodeTarget -Force
Copy-Item -LiteralPath $DesktopBinary -Destination $desktopTarget -Force

$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$shortcutPath = Join-Path $startMenu "DecentralHost.lnk"
$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $desktopTarget
$shortcut.WorkingDirectory = $installDir
$shortcut.Description = "DecentralHost node and provider dashboard"
$shortcut.Save()

Write-Host "DecentralHost installed to $installDir"
Write-Host "Node binary: $nodeTarget"
Write-Host "Desktop console: $desktopTarget"
Start-Process -FilePath $desktopTarget -WorkingDirectory $installDir
