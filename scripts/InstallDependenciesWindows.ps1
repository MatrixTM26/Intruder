Write-Host "Installing .NET SDK 8 for NetPenToolkit (Windows)"

$installerUrl = "https://dot.net/v1/dotnet-install.ps1"
$installerPath = "$env:TEMP\dotnet-install.ps1"

Invoke-WebRequest -Uri $installerUrl -OutFile $installerPath
& $installerPath -Channel 8.0 -InstallDir "$env:LOCALAPPDATA\Microsoft\dotnet"

$env:Path += ";$env:LOCALAPPDATA\Microsoft\dotnet"
[Environment]::SetEnvironmentVariable("Path", $env:Path, "User")

Write-Host "Done. Verify with: dotnet --version"
Write-Host "Note: wifi-scan and rdp-probe commands on Windows require running this toolkit as Administrator for best results."
