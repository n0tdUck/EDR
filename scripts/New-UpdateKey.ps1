<#
.SYNOPSIS
    Creates the key that software updates are signed with. Run it once, by hand.

.DESCRIPTION
    * Creates the GitHub environment "update-publish", limited to the default branch.
    * Stores the private key there as the secret UPDATE_SIGNING_KEY (needs a signed-in "gh").
    * Saves a backup of the private key to -BackupFile. Move it to offline storage.
    * Writes the public key to src/common/update_key.h. Commit that file.

    The private key is never displayed. Running the script again makes a new key:
    installed agents would refuse its updates. See docs/RELEASING.md to change keys.

.EXAMPLE
    .\scripts\New-UpdateKey.ps1 -BackupFile E:\bastion-update-key.txt
#>
param(
    [Parameter(Mandatory = $true)][string]$BackupFile,
    [string]$Repository = "n0tdUck/EDR",
    [switch]$Replace
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$headerPath = Join-Path $root "src\common\update_key.h"
$header = [IO.File]::ReadAllText($headerPath)
$pattern = '(?m)^#define BST_UPDATE_KEY_PRIMARY "([0-9a-f]*)"'
$current = [regex]::Match($header, $pattern)
if (-not $current.Success) { throw "BST_UPDATE_KEY_PRIMARY not found in $headerPath" }
if ($current.Groups[1].Value -and -not $Replace) { throw "An update key already exists. Read 'Changing the update key' in docs/RELEASING.md before using -Replace." }

$backup = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupFile)
if (Test-Path -LiteralPath $backup) { throw "$backup already exists" }
$parent = Split-Path -Parent $backup
if (-not (Test-Path -LiteralPath $parent)) { throw "Folder $parent does not exist" }
Push-Location -LiteralPath $parent
$inGit = $false
try {
    $ErrorActionPreference = "Continue"
    $inGit = (git rev-parse --is-inside-work-tree 2>$null) -eq "true"
} finally { Pop-Location; $ErrorActionPreference = "Stop" }
if ($inGit) { throw "Save the backup outside any Git repository, so that it cannot be committed" }

function Invoke-Gh([string]$what, [scriptblock]$command) {
    $ErrorActionPreference = "Continue"
    $result = & $command
    if ($LASTEXITCODE -ne 0) { throw "$what failed. Check 'gh auth status' and your access to $Repository." }
    return $result
}
$branch = Invoke-Gh "Reading the repository" { gh api "repos/$Repository" --jq .default_branch }
Invoke-Gh "Creating the environment" {
    '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' |
        gh api -X PUT "repos/$Repository/environments/update-publish" --input - --silent
}
$policies = Invoke-Gh "Reading the branch rule" { gh api "repos/$Repository/environments/update-publish/deployment-branch-policies" --jq ".branch_policies[].name" }
if (@($policies) -notcontains $branch) {
    Invoke-Gh "Limiting the environment to $branch" {
        gh api -X POST "repos/$Repository/environments/update-publish/deployment-branch-policies" -f "name=$branch" --silent
    }
}

$parameters = New-Object Security.Cryptography.CngKeyCreationParameters
$parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
$key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $parameters)
$private = [Convert]::ToBase64String($key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob))
$blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
$public = ([BitConverter]::ToString($blob, 8) -replace '-', '').ToLowerInvariant()

# Backup first: a secret stored in GitHub cannot be read back.
[IO.File]::WriteAllText($backup, $private)
Invoke-Gh "Storing the secret" { $private | gh secret set UPDATE_SIGNING_KEY --env update-publish --repo $Repository }
[IO.File]::WriteAllText($headerPath, [regex]::Replace($header, $pattern, "#define BST_UPDATE_KEY_PRIMARY `"$public`""))

Write-Host "Update key created." -ForegroundColor Green
Write-Host "  Secret:  UPDATE_SIGNING_KEY in the environment update-publish ($branch only)"
Write-Host "  Backup:  $backup  <- move this to offline storage; anyone who has it can sign updates"
Write-Host "  Commit:  src/common/update_key.h"
