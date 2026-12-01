<#
.SYNOPSIS
    Sets the product version and opens its CHANGELOG section, for a release merge request.

.DESCRIPTION
    * src/common/bastion_version.h: BST_VERSION_MAJOR/MINOR/PATCH
    * CHANGELOG.md: the "## [Unreleased]" notes become "## [<version>] - <date>",
      and a new empty "## [Unreleased]" section is added above them.
    After merging, tag the merge commit:  git tag v<version>; git push origin v<version>

.EXAMPLE
    .\scripts\bump_version.ps1 1.1.0
#>
param([Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$major, $minor, $patch = $Version.Split(".")

$headerPath = Join-Path $Root "src\common\bastion_version.h"
$header = [IO.File]::ReadAllText($headerPath)
$header = $header -replace '(#define BST_VERSION_MAJOR )\d+', "`${1}$major"
$header = $header -replace '(#define BST_VERSION_MINOR )\d+', "`${1}$minor"
$header = $header -replace '(#define BST_VERSION_PATCH )\d+', "`${1}$patch"
[IO.File]::WriteAllText($headerPath, $header)

$changelogPath = Join-Path $Root "CHANGELOG.md"
$changelog = [IO.File]::ReadAllText($changelogPath)
if ($changelog -match "(?m)^## \[$([regex]::Escape($Version))\]") { throw "CHANGELOG.md already has a section for $Version" }
if ($changelog -notmatch '(?m)^## \[Unreleased\]') { throw "CHANGELOG.md has no '## [Unreleased]' section" }
$date = Get-Date -Format "yyyy-MM-dd"
$changelog = [regex]::new('(?m)^## \[Unreleased\][ \t]*\r?$').Replace($changelog, "## [Unreleased]`n`n## [$Version] - $date", 1)
[IO.File]::WriteAllText($changelogPath, $changelog)

Write-Host "Version set to $Version. Review CHANGELOG.md, open a merge request, and after merging tag v$Version." -ForegroundColor Green
