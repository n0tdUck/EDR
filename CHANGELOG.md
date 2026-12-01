# Changelog

All notable changes to Bastion Endpoint Security are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org). Each release's section is
also its GitLab Release notes; `scripts/bump_version.ps1` opens a new section.

## [Unreleased]

### Added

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

## [1.0.0]

- First release: kernel sensor and minifilter, Sigma EDR with correlation, YARA EPP
  with real-time, archive, memory and AMSI scanning, exploit protection,
  self-protection, management console, `bastionctl` and MSI installer.
