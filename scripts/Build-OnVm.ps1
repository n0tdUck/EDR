<#
.SYNOPSIS
    Builds and tests Bastion on a build VM over SSH and brings the installer back.

.DESCRIPTION
    Sends the current code (including uncommitted changes, without anything Git
    ignores) to the VM, runs scripts\build.ps1 and the rule tests there, and copies
    the results to out\dist. Nothing is built on this computer. Any failed step
    ends the script with an error.

    One-time setup: docs\BUILD-VM.md.

.EXAMPLE
    .\scripts\Build-OnVm.ps1 -BuildNumber 12

.EXAMPLE
    # only compile and test, no driver and no installer
    .\scripts\Build-OnVm.ps1 -Steps configure,build,test
#>
param(
    [int]$BuildNumber = 0,
    [string[]]$Steps = @("configure", "build", "test", "driver", "stage", "sign", "msi"),
    [string]$VmHost = "bastion-build",     # Host entry in ~\.ssh\config
    [string]$RemoteRoot = "C:\Build",      # holds EDR, vcpkg and the transferred files
    [switch]$Clean                         # discard the VM's previous build output first
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root "out"
$Dist = Join-Path $Out "dist"
$ssh = "$env:SystemRoot\System32\OpenSSH\ssh.exe"
$scp = "$env:SystemRoot\System32\OpenSSH\scp.exe"
$tar = "$env:SystemRoot\System32\tar.exe"
# BatchMode: fail instead of asking for a password.
$options = @("-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30")
$Steps = @($Steps | ForEach-Object { $_ -split "," } | Where-Object { $_ })
$known = "configure", "build", "test", "driver", "stage", "sign", "msi"
$wrong = @($Steps | Where-Object { $known -notcontains $_ })
if ($wrong -or -not $Steps) { throw "Unknown step: $($wrong -join ', '). Use: $($known -join ', ')" }
if ($RemoteRoot -notmatch '^[A-Za-z]:\\[\w\\.-]+$') { throw "RemoteRoot must be a simple folder path such as C:\Build." }

function Invoke-Tool([string]$what, [scriptblock]$toolBlock) {
    # A tool's stderr output must not end the script in Windows PowerShell; the exit code decides.
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $toolBlock } finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

# Runs on the VM.
$remoteScript = @'
param([string]$Root, [string]$Id, [string]$Steps, [int]$BuildNumber, [string]$ArchiveHash, [switch]$Clean)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$source = "$Root\EDR"; $dist = "$source\out\dist"; $archive = "$Root\$Id.tgz"
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
$env:VCPKG_ROOT = "$Root\vcpkg"
$env:VCPKG_DISABLE_METRICS = "1"; $env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"; $env:DOTNET_NOLOGO = "1"

function Run([string]$what, [scriptblock]$command) {
    Write-Host "==> $what" -ForegroundColor Cyan
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $command } finally { $ErrorActionPreference = $saved }
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

$lock = $null
try {
    try { $lock = [IO.File]::Open("$Root\build.lock", "OpenOrCreate", "ReadWrite", "None") }
    catch { throw "Another build is running on this VM." }
    if ((Get-FileHash $archive).Hash -ne $ArchiveHash) { throw "The code arrived damaged." }

    # Replace the sources, but keep out\ so that repeat builds are fast.
    New-Item -ItemType Directory -Force $source | Out-Null
    Get-ChildItem $source -Force | Where-Object { $Clean -or $_.Name -ne "out" } | Remove-Item -Recurse -Force
    Remove-Item $dist, "$source\out\stage" -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $dist) { throw "The previous results could not be removed." }
    Run "Unpack" { & "$env:SystemRoot\System32\tar.exe" -xzf $archive -C $source }
    New-Item -ItemType Directory -Force $dist | Out-Null

    $list = $Steps -split ","
    $build = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "$source\scripts\build.ps1", "-Steps", $Steps, "-BuildNumber", $BuildNumber)
    if ($list -contains "sign" -or $list -contains "msi") {
        # Machine store: an SSH session that signed in with a key cannot use the user's private keys.
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
            $_.Subject -eq "CN=Bastion Endpoint Security Test Signing" -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1
        if (-not $cert) { throw "The VM has no test signing certificate. See docs\BUILD-VM.md." }
        $build += @("-SignToolArgs", "/fd sha256 /sm /sha1 $($cert.Thumbprint)")
        Export-Certificate -Cert $cert -FilePath "$dist\BastionTestSigning.cer" | Out-Null
        Copy-Item "$source\scripts\Enable-TestSigning.ps1" $dist
    }
    Run "build.ps1 $Steps" { & powershell.exe @build }

    if ($list -contains "test") {
        $env:Path += ";$source\out\build\vcpkg_installed\x64-windows-static\tools\yara"
        $env:TEMP = $env:TMP = "$source\out\test-tmp"
        New-Item -ItemType Directory -Force $env:TEMP | Out-Null
        Push-Location $source
        try {
            Run "Sigma rule files" { & python scripts\check_yaml_duplicates.py rules\sigma }
            Run "YARA rules" { & python tests\yara_tests.py }
        } finally { Pop-Location }
        Copy-Item "$source\out\build\Testing\Temporary\LastTest.log" "$dist\unit-tests.log" -ErrorAction SilentlyContinue
    }
    Run "Pack the results" { & "$env:SystemRoot\System32\tar.exe" -czf "$Root\$Id-dist.tgz" -C $dist . }
    Write-Host "RESULT-HASH $((Get-FileHash "$Root\$Id-dist.tgz").Hash)"
    exit 0
} catch {
    Write-Host "BUILD VM ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
    Remove-Item $archive -Force -ErrorAction SilentlyContinue
}
'@

$started = Get-Date
$id = "job-" + [Guid]::NewGuid().ToString("N").Substring(0, 12)
$work = Join-Path $Out $id
$remote = $RemoteRoot.Replace("\", "/")
New-Item -ItemType Directory -Force $work, $Dist | Out-Null
$connected = $false
try {
    Invoke-Tool "Connecting to $VmHost" { & $ssh @options $VmHost "if not exist $RemoteRoot\vcpkg\vcpkg.exe exit 3" }
    $connected = $true

    # Tracked and new files; files deleted here but not yet committed are left out.
    $files = Invoke-Tool "git ls-files" { & git -c core.quotepath=off -C $Root ls-files --cached --others --exclude-standard }
    $files = @($files | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath (Join-Path $Root $_) -PathType Leaf })
    [IO.File]::WriteAllLines("$work\files.txt", [string[]]$files)
    try { Invoke-Tool "Packing the code" { & $tar -czf "$work\$id.tgz" -C $Root -T "$work\files.txt" } }
    catch { throw "$($_.Exception.Message). If a file could not be opened, a program is using it or antivirus software blocks it (rules\yara and tests\yara_tests.py contain malware patterns)." }
    [IO.File]::WriteAllText("$work\$id.ps1", $remoteScript, (New-Object Text.UTF8Encoding($true)))
    $hash = (Get-FileHash "$work\$id.tgz").Hash
    Write-Host "==> Sending $($files.Count) files to $VmHost" -ForegroundColor Cyan
    Invoke-Tool "Sending the code" { & $scp -q @options "$work\$id.tgz" "$work\$id.ps1" "${VmHost}:$remote/" }

    $remoteCommand = "powershell -NoProfile -ExecutionPolicy Bypass -File $RemoteRoot\$id.ps1 -Root $RemoteRoot -Id $id" +
        " -Steps $($Steps -join ',') -BuildNumber $BuildNumber -ArchiveHash $hash" + $(if ($Clean) { " -Clean" })
    $log = Join-Path $Dist "build-vm.log"
    Invoke-Tool "The build on $VmHost" { & $ssh @options $VmHost $remoteCommand | Tee-Object -FilePath $log }

    $expected = (Select-String -Path $log -Pattern "^RESULT-HASH ([0-9A-F]{64})" | Select-Object -Last 1).Matches.Groups[1].Value
    Invoke-Tool "Fetching the results" { & $scp -q @options "${VmHost}:$remote/$id-dist.tgz" "$work\" }
    if (-not $expected -or (Get-FileHash "$work\$id-dist.tgz").Hash -ne $expected) { throw "The results arrived damaged." }
    New-Item -ItemType Directory -Force "$work\dist" | Out-Null
    Invoke-Tool "Unpacking the results" { & $tar -xzf "$work\$id-dist.tgz" -C "$work\dist" }
    $msi = @(Get-ChildItem "$work\dist\*.msi")
    if ($Steps -contains "msi" -and $msi.Count -ne 1) { throw "The VM returned $($msi.Count) installers instead of one." }
    Copy-Item "$work\dist\*" $Dist -Recurse -Force

    Write-Host ("Built and tested on {0} in {1:n1} minutes." -f $VmHost, ((Get-Date) - $started).TotalMinutes) -ForegroundColor Green
    if ($msi) { Write-Host "MSI: $(Join-Path $Dist $msi[0].Name)" -ForegroundColor Green }
} finally {
    if ($connected) {
        $ErrorActionPreference = "Continue"
        & $ssh @options $VmHost "del /q $RemoteRoot\$id.ps1 $RemoteRoot\$id.tgz $RemoteRoot\$id-dist.tgz 2>nul & exit 0"
    }
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
