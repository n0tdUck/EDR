<#
.SYNOPSIS
    Creates the signed update.json that installed agents read to find an update.

.DESCRIPTION
    The signing key is the base64 PKCS#8 text made by New-UpdateKey.ps1, taken
    from the environment variable UPDATE_SIGNING_KEY so that it never appears on a
    command line. Unless -SkipKeyCheck is given, the key must match one of the
    public keys in src/common/update_key.h: agents would refuse anything else.

.EXAMPLE
    .\scripts\New-UpdateManifest.ps1 -Msi out\dist\BastionEndpointSecurity-1.1.0.42-x64.msi -DriverSigning test -Output update.json
#>
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][ValidateSet("test", "production")][string]$DriverSigning,
    [Parameter(Mandatory = $true)][string]$Output,
    [switch]$SkipKeyCheck
)
$ErrorActionPreference = "Stop"
$file = Get-Item -LiteralPath $Msi
if ($file.Name -notmatch '^BastionEndpointSecurity-(\d+\.\d+\.\d+\.\d+)-x64\.msi$') { throw "Unexpected installer name: $($file.Name)" }
$version = $Matches[1]
if (-not $env:UPDATE_SIGNING_KEY) { throw "UPDATE_SIGNING_KEY is not set (see docs/RELEASING.md)" }

$manifest = [ordered]@{
    product       = "BastionEndpointSecurity"
    version       = $version
    file          = $file.Name
    size          = $file.Length
    sha256        = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    driverSigning = $DriverSigning
}
$bytes = [Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Compress))

$key = [Security.Cryptography.CngKey]::Import([Convert]::FromBase64String($env:UPDATE_SIGNING_KEY.Trim()),
    [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
$ecdsa = New-Object Security.Cryptography.ECDsaCng $key
try {
    if ($ecdsa.KeySize -ne 256) { throw "UPDATE_SIGNING_KEY is not a P-256 key" }
    if (-not $SkipKeyCheck) {
        $blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        $public = ([BitConverter]::ToString($blob, 8) -replace '-', '').ToLowerInvariant()
        $header = Get-Content (Join-Path $PSScriptRoot "..\src\common\update_key.h") -Raw
        if ($header.ToLowerInvariant() -notmatch "`"$public`"") {
            throw "UPDATE_SIGNING_KEY does not match a public key in src/common/update_key.h"
        }
    }
    $signature = $ecdsa.SignData($bytes, [Security.Cryptography.HashAlgorithmName]::SHA256)
} finally {
    $ecdsa.Dispose()
}
$json = [ordered]@{ manifest = [Convert]::ToBase64String($bytes); signature = [Convert]::ToBase64String($signature) } | ConvertTo-Json
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
[IO.File]::WriteAllText($target, $json)
Write-Host "Signed update information for $version written to $target"
