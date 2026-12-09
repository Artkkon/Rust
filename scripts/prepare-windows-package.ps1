$ErrorActionPreference = "Stop"
$repositoryRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$nodeBinary = Join-Path $repositoryRoot "target\release\rust.exe"
$resourceDirectory = Join-Path $repositoryRoot "desktop\src-tauri\resources"
$bundledNode = Join-Path $resourceDirectory "decentralhost.exe"

if (-not (Test-Path $nodeBinary -PathType Leaf)) {
    throw "Release node binary was not found at $nodeBinary. Build the root Rust package first."
}

New-Item -ItemType Directory -Force -Path $resourceDirectory | Out-Null
Copy-Item -Path $nodeBinary -Destination $bundledNode -Force
Write-Host "Prepared bundled node binary: $bundledNode"
