param(
    [string]$Version = "0.1.0",
    [string]$BinDir = "target\release",
    [string]$OutDir = "target\dist",
    [string]$Thumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$bins = @("uncentral.exe", "uncentral-seeder.exe", "uncentral-ctl.exe")
foreach ($b in $bins) {
    $p = Join-Path $BinDir $b
    if (-Not (Test-Path $p)) {
        throw "Missing Windows release binary: $p"
    }
}

if ($Thumbprint -ne "") {
    & "$PSScriptRoot\sign.ps1" -BinaryDir $BinDir -Thumbprint $Thumbprint -TimestampUrl $TimestampUrl
}

# 1. Portable ZIP bundle
$portableDir = Join-Path $OutDir "Uncentral-$Version-windows-x64-portable"
if (Test-Path $portableDir) { Remove-Item -Recurse -Force $portableDir }
New-Item -ItemType Directory -Force -Path $portableDir | Out-Null

foreach ($b in $bins) {
    Copy-Item (Join-Path $BinDir $b) (Join-Path $portableDir $b)
}
Copy-Item "packaging\assets\uncentral.ico" (Join-Path $portableDir "uncentral.ico")

$zipPath = Join-Path $OutDir "Uncentral-$Version-windows-x64-portable.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path "$portableDir\*" -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $portableDir

# 2. MSI Installer via WiX v4/v5 (pre-installed on GitHub windows-latest or via `dotnet tool install -g wix`)
$msiPath = Join-Path $OutDir "Uncentral-$Version-windows-x64.msi"
if (Get-Command wix -ErrorAction SilentlyContinue) {
    wix build "packaging\windows\uncentral.wxs" `
        -d "Version=$Version" `
        -d "BinDir=$BinDir" `
        -arch x64 `
        -o $msiPath
    if ($Thumbprint -ne "") {
        signtool sign /fd SHA256 /sha1 $Thumbprint /tr $TimestampUrl /td SHA256 $msiPath
        signtool verify /pa /v $msiPath
    }
    Write-Host "Built Windows MSI: $msiPath"
} else {
    Write-Warning "WiX CLI (`wix`) not found; built portable ZIP only ($zipPath)."
}

Write-Host "Built Windows portable ZIP: $zipPath"
