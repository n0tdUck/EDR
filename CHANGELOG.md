# Changelog

All notable changes to Bastion Endpoint Security are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org). Each release's section is
also its GitLab Release notes; `scripts/bump_version.ps1` opens a new section.

## [Unreleased]

### Added
- `scripts/Build-OnVm.ps1` builds and tests on a separate VM over SSH (docs/BUILD-VM.md).

## [1.1.0] - 2026-12-23

### Added
- **Update** button (console, *Settings*) and `bastionctl update`: the agent downloads the newest
  version from GitHub Releases, checks its signature and checksum, and installs it.
- Every build of the default branch that passes all tests is published as a signed update.
- GitLab CI/CD pipeline built from the shared ci-templates components: Windows build
  and tests, test-signed MSI, smoke test, nightly kernel-mode test in a Hyper-V VM
  with Driver Verifier, optional CodeQL with the Windows driver suite, and a tag-driven
  release with Azure Trusted Signing and attestation-signed driver (docs/CI.md,
  docs/RELEASING.md).
- `scripts/package.ps1` (MSI and driver CAB packaging, SBOM of bundled libraries),
  `scripts/bump_version.ps1`.
- `scripts/smoke_test.ps1 -ExpectDriver`: kernel driver connected, pre-execution
  blocking, and self-protection checks (process, files, service key, driver unload).

### Changed

- `scripts/build.ps1` runs under Windows PowerShell 5.1 as well as PowerShell 7,
  accepts complete signtool arguments (`-SignToolArgs`), and uses WiX from the
  repository's .NET tool manifest when it is not installed globally.

### Fixed

- YARA rule `Bastion_Script_Offensive_Framework` matched, and AMSI therefore blocked, any
  PowerShell script that declares a function. `Bastion_Webshell_ASPX_Command` had the same
  mistake: a wildcard that also counted a string the condition requires separately.
- The agent never started after a reboot while tamper protection was on: the driver removed
  the access that `services.exe` and `csrss.exe` need to create the new agent process.
- Upgrading over an installed version failed with error 1603 (2613: RemoveExistingProducts
  sequenced incorrectly).

## [1.0.0]

- First release: kernel sensor and minifilter, Sigma EDR with correlation, YARA EPP
  with real-time, archive, memory and AMSI scanning, exploit protection,
  self-protection, management console, `bastionctl` and MSI installer.
