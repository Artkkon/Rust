$ErrorActionPreference = "Stop"
$iconDirectory = Join-Path $PSScriptRoot "..\desktop\src-tauri\icons"
New-Item -ItemType Directory -Force -Path $iconDirectory | Out-Null
$iconBase64 = "AAABAAEAQEAAAAEAIABLAQAAFgAAAIlQTkcNChoKAAAADUlIRFIAAABAAAAAQAgGAAAAqmlx3gAAARJJREFUeNrt28ERwjAMRFE1wJUS0n8FVEIHNMAtVBDGUnblePIPujG29IZg48jxeG77nSMAAAAAAAAwx/Z6l2NZgDNFd2LECoU7IWKlwh0QsWrxKoSYXbxqjHaAjiQ75gh3Yt2PmB1g5pLlmFsOcIWNlQ1g5nrtmjvcv/Yzl1kZgHqZ+nz3w3DPDUAWQLGJcQOM5AlABWBk0KsAVBFOA1QmzgA48ygDjH72aNwsQGZ8GYBzba8AKPYMEgDFxsYJkM0dAABEAP+KcgUAADQDVJ/rboBM/nwDAACAfQAAAPBvkPMAToQ4E+RUGADeDAHA22H6A+gQoUeILjH6BOkUpVeYbnHuC3BjhDtD3BoDAAAAbhA/Nb3byIfIY4kAAAAASUVORK5CYII="
$iconPath = Join-Path $iconDirectory "icon.ico"
[IO.File]::WriteAllBytes($iconPath, [Convert]::FromBase64String($iconBase64))
Write-Host "Generated Windows application icon: $iconPath"
