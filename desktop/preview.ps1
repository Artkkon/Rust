# Run from any directory. The preview has its own WebView identifier and target.
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot 'src-tauri')
$previous = $env:TAURI_CONFIG
try {
    $target = 'target/preview'
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    # Single PNG entry in an ICO container, using the repository's 64x64 RGBA icon.
    $png = [IO.File]::ReadAllBytes((Resolve-Path 'icons/icon.png').Path)
    if ([BitConverter]::ToString($png, 16, 10) -ne '00-00-00-40-00-00-00-40-08-06') {
        throw 'Expected a 64x64 RGBA desktop icon.'
    }
    $header = [byte[]](0,0,1,0,1,0,64,64,0,0,1,0,32,0)
    $ico = $header + [BitConverter]::GetBytes([int]$png.Length) + [byte[]](22,0,0,0) + $png
    [IO.File]::WriteAllBytes((Join-Path $PWD "$target/preview.ico"), $ico)
    $env:TAURI_CONFIG = '{"identifier":"org.decentralhost.desktop.preview","bundle":{"resources":[],"icon":["target/preview/preview.ico"]}}'
    cargo run --features preview --target-dir $target
    if ($LASTEXITCODE -ne 0) { throw "Desktop preview failed ($LASTEXITCODE)" }
} finally {
    $env:TAURI_CONFIG = $previous
    Pop-Location
}
