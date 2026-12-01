<#
.SYNOPSIS
    Packaging entry point for CI (the ci-templates "windows-package" component)
    and for local release builds.

.DESCRIPTION
    -Mode msi  Builds the user-mode binaries and the driver, stages, signs and
               packages the MSI into out\dist, plus the SBOM of the bundled
               third-party libraries (vcpkg SPDX documents, zipped).
               With BASTION_ATTESTED_DRIVER_URL set, the Microsoft-signed driver
               is downloaded from that URL (GitLab package registry, job token)
               and packaged instead of building one.
    -Mode cab  Builds only the driver and creates the CAB to submit to Microsoft
               Partner Center for attestation signing (out\dist\BastionDrv-<ver>.cab).
               Partner Center requires the CAB to be signed with your EV
               certificate; that happens outside CI (see docs/RELEASING.md).

    Signing: CI passes the signtool arguments in CT_SIGNTOOL_ARGS (test certificate
    or Azure Trusted Signing). Locally, use -TestSign or -CertThumbprint.
    Version/build number: VERSION and BUILD_NUMBER from the CI version job, else
    the header and 0.

.EXAMPLE
    .\scripts\package.ps1 -TestSign
.EXAMPLE
    .\scripts\package.ps1 -Mode cab
#>
param(
    [ValidateSet("msi", "cab")][string]$Mode = "msi",
    [switch]$TestSign,
    [string]$CertThumbprint = "",
    [string]$TimestampUrl = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Build = Join-Path $PSScriptRoot "build.ps1"
$Dist = Join-Path $Root "out\dist"
New-Item -ItemType Directory -Force $Dist | Out-Null

# The MSI version is major.minor.(patch*1000 + build) (see build.ps1), so the build
# number must stay below 1000. CI pipeline numbers grow without bound: wrap them.
$BuildNumber = if ($env:BUILD_NUMBER) { [int]$env:BUILD_NUMBER % 1000 } else { 0 }
$header = Get-Content (Join-Path $Root "src\common\bastion_version.h") -Raw
$Version = ("MAJOR", "MINOR", "PATCH" | ForEach-Object { [regex]::Match($header, "BST_VERSION_$_ (\d+)").Groups[1].Value }) -join "."

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "==> $what" -ForegroundColor Cyan
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"   # native tools write progress to stderr
    try { & $cmd } finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

$signArgs = @{}
if ($env:CT_SIGNTOOL_ARGS) { $signArgs.SignToolArgs = $env:CT_SIGNTOOL_ARGS }
elseif ($CertThumbprint) { $signArgs.CertThumbprint = $CertThumbprint; if ($TimestampUrl) { $signArgs.TimestampUrl = $TimestampUrl } }
elseif ($TestSign) { $signArgs.TestSign = $true }

if ($Mode -eq "cab") {
    & $Build -Steps driver -BuildNumber $BuildNumber
    $drv = Join-Path $Root "out\driver\Release"
    $ddf = Join-Path $Root "out\BastionDrv.ddf"
    $cab = "BastionDrv-$Version.$BuildNumber.cab"
    @"
.OPTION EXPLICIT
.Set CabinetFileCountThreshold=0
.Set FolderFileCountThreshold=0
.Set FolderSizeThreshold=0
.Set MaxCabinetSize=0
.Set MaxDiskFileCount=0
.Set MaxDiskSize=0
.Set CompressionType=MSZIP
.Set Cabinet=on
.Set Compress=on
.Set CabinetNameTemplate=$cab
.Set DiskDirectoryTemplate=$Dist
.Set DestinationDir=BastionDrv
"$(Join-Path $Root 'src\driver\BastionDrv.inf')"
"$drv\BastionDrv.sys"
"$drv\BastionDrv.pdb"
"@ | Set-Content $ddf -Encoding ascii
    Invoke-Checked "Driver CAB for attestation signing" { makecab /F $ddf /L $Dist }
    Remove-Item (Join-Path $Root "setup.inf"), (Join-Path $Root "setup.rpt") -ErrorAction SilentlyContinue
    Write-Host "CAB: $(Join-Path $Dist $cab) (sign it with the EV certificate, then submit it in Partner Center)" -ForegroundColor Green
    exit 0
}

# ---- MSI
if (Get-Command wix -ErrorAction SilentlyContinue) {
    $wixExe = "wix"; $wixPre = @()
} else {
    Invoke-Checked "WiX (dotnet tool restore)" { dotnet tool restore }
    $wixExe = "dotnet"; $wixPre = @("tool", "run", "wix")
}
$extensions = & $wixExe @wixPre extension list -g 2>&1 | Out-String
if ($extensions -notmatch "WixToolset\.UI\.wixext\s+5\.0\.2") {
    Invoke-Checked "WiX UI extension" { & $wixExe @wixPre extension add -g WixToolset.UI.wixext/5.0.2 }
}

$steps = @("configure", "build", "driver", "stage", "sign", "msi")
if ($env:BASTION_ATTESTED_DRIVER_URL) {
    $attested = Join-Path $Root "out\attested\BastionDrv.sys"
    New-Item -ItemType Directory -Force (Split-Path $attested) | Out-Null
    $headers = if ($env:CI_JOB_TOKEN) { @{ "JOB-TOKEN" = $env:CI_JOB_TOKEN } } else { @{} }
    Write-Host "==> Downloading the attestation-signed driver" -ForegroundColor Cyan
    Invoke-WebRequest $env:BASTION_ATTESTED_DRIVER_URL -Headers $headers -OutFile $attested
    $sig = Get-AuthenticodeSignature $attested
    if ($sig.SignerCertificate.Subject -notmatch "Microsoft Windows Hardware Compatibility Publisher") {
        throw "the downloaded driver is not signed by Microsoft (signer: $($sig.SignerCertificate.Subject))"
    }
    $signArgs.SignedDriver = $attested
    $steps = $steps | Where-Object { $_ -ne "driver" }
}

& $Build -Steps ($steps -join ",") -BuildNumber $BuildNumber @signArgs

# Test-signed builds: ship the helper that trusts the certificate on a test machine.
if ($env:CT_SIGN_MODE -eq "test" -or $TestSign) {
    Copy-Item (Join-Path $PSScriptRoot "Enable-TestSigning.ps1") $Dist -Force
}

# SBOM: vcpkg writes an SPDX document for every library it builds.
$spdx = @(Get-ChildItem (Join-Path $Root "out\build\vcpkg_installed\x64-windows-static\share") -Recurse -Filter vcpkg.spdx.json -ErrorAction SilentlyContinue)
if ($spdx.Count -gt 0) {
    $sbomDir = Join-Path $Root "out\sbom"
    Remove-Item -Recurse -Force $sbomDir -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $sbomDir | Out-Null
    foreach ($f in $spdx) { Copy-Item $f.FullName (Join-Path $sbomDir "$($f.Directory.Name).spdx.json") }
    Compress-Archive -Path "$sbomDir\*" -DestinationPath (Join-Path $Dist "BastionEndpointSecurity-$Version.$BuildNumber-sbom-spdx.zip") -Force
    Write-Host "SBOM: $($spdx.Count) SPDX document(s)"
}
exit 0
