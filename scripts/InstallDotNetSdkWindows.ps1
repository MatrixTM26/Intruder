Write-Host "Installing .NET SDK 8 for INTRUDER (Windows)"
Write-Host "No other tool is required - all scanning is done by INTRUDER's own code via native Windows APIs."

$installerUrl = "https://dot.net/v1/dotnet-install.ps1"
$installerPath = "$env:TEMP\dotnet-install.ps1"

Invoke-WebRequest -Uri $installerUrl -OutFile $installerPath
& $installerPath -Channel 8.0 -InstallDir "$env:LOCALAPPDATA\Microsoft\dotnet"

$env:Path += ";$env:LOCALAPPDATA\Microsoft\dotnet"
[Environment]::SetEnvironmentVariable("Path", $env:Path, "User")

Write-Host "Done. Verify with: dotnet --version"
Write-Host "Note: run as Administrator for the most reliable wifi-scan and lan-discover results."
