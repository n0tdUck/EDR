# Checks that agents accept what scripts/New-UpdateManifest.ps1 signs, using a throw-away key.
param([Parameter(Mandatory = $true)][string]$Verifier)
$ErrorActionPreference = "Stop"
$dir = Join-Path ([IO.Path]::GetTempPath()) ("bastion-update-" + [guid]::NewGuid())
New-Item -ItemType Directory $dir | Out-Null
$savedKey = $env:UPDATE_SIGNING_KEY
try {
    $msi = Join-Path $dir "BastionEndpointSecurity-1.1.0.42-x64.msi"
    [IO.File]::WriteAllText($msi, "not a real installer")
    $parameters = New-Object Security.Cryptography.CngKeyCreationParameters
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $parameters)
    $env:UPDATE_SIGNING_KEY = [Convert]::ToBase64String($key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob))
    $public = [BitConverter]::ToString($key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob), 8) -replace '-', ''
    $json = Join-Path $dir "update.json"
    $script = Join-Path $PSScriptRoot "..\scripts\New-UpdateManifest.ps1"

    & $script -Msi $msi -DriverSigning test -Output $json -SkipKeyCheck
    & $Verifier verify $public $json $msi
    if ($LASTEXITCODE -ne 0) { throw "a correctly signed update was rejected" }

    [IO.File]::WriteAllText($msi, "NOT a real installer")
    & $Verifier verify $public $json $msi
    if ($LASTEXITCODE -eq 0) { throw "a changed installer was accepted" }

    $refused = $false
    try { & $script -Msi $msi -DriverSigning test -Output $json } catch { $refused = "$_" -match "does not match a public key" }
    if (-not $refused) { throw "signing with a key that agents do not know was not refused" }
    Write-Host "PASS"
} finally {
    $env:UPDATE_SIGNING_KEY = $savedKey
    Remove-Item -LiteralPath $dir -Recurse -Force
}
