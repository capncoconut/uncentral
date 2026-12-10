param(
    [Parameter(Mandatory=$true)][string]$BinaryDir,
    [Parameter(Mandatory=$true)][string]$Thumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$targets = @("uncentral.exe", "uncentral-seeder.exe", "uncentral-ctl.exe")

foreach ($bin in $targets) {
    $fullPath = Join-Path $BinaryDir $bin
    if (-Not (Test-Path $fullPath)) {
        throw "Missing binary: $fullPath"
    }
    signtool sign /fd SHA256 /sha1 $Thumbprint /tr $TimestampUrl /td SHA256 $fullPath
    signtool verify /pa /v $fullPath
}
Write-Host "All Uncentral Windows binaries signed and verified."
