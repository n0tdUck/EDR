# Continuous integration (GitLab)

New here? Read [CI-QUICKSTART.md](CI-QUICKSTART.md) first.

[`.gitlab-ci.yml`](../.gitlab-ci.yml) is assembled from the shared **ci-templates**
components (CI/CD Catalog project, expected at `<top-level group>/ci-templates`) plus
two project jobs. The GitHub Actions workflow in `.github/workflows/build.yml`
covers the same build for a GitHub-hosted copy of the repository.

## What runs when

| Job | Stage | Runner tag | Merge request | `main` | Nightly / manual | Tag `v*` |
|---|---|---|---|---|---|---|
| `version` – version from `bastion_version.h`, tag check | .pre | shared Linux | ✓ | ✓ | ✓ | ✓ |
| `rules:sigma-yara` – Sigma engine (ASan/UBSan), rule corpus, YARA tests | check | shared Linux | ✓ | ✓ | | ✓ |
| `secret_detection` | check | shared Linux | ✓ | ✓ | | |
| `build:windows` – CMake build, ctest (JUnit in the MR) | build | `windows-build` | ✓ | ✓ | ✓ | ✓ |
| `codeql` – CodeQL + Windows driver suite (opt-in, see below) | build | `windows-build` | | ✓ | ✓ | |
| `package:msi` – test-signed MSI, symbols, SBOM | package | `windows-build` | ✓ | ✓ | ✓ | |
| `smoke:degraded` – install, smoke test without driver, uninstall | verify | `windows-smoke` | ✓ | ✓ | ✓ | |
| `driver:vm` – smoke test `-ExpectDriver` in a Hyper-V VM, Driver Verifier | driver | `hyperv` | | manual | ✓ | |
| `release:driver-cab` – driver CAB for attestation signing | package | `windows-build` | | | | ✓ |
| `release:msi` – release-signed MSI with the attested driver (manual, environment `release`) | release | `windows-build` (protected) | | | | ✓ |
| `smoke:release` – smoke test of the release MSI with the driver loaded | release | `windows-smoke` | | | | ✓ |
| `release:publish` – package registry, SHA256SUMS, GitLab Release | release | shared Linux | | | | ✓ |

## Runners

| Tag | Machine | Setup |
|---|---|---|
| `windows-build` | Persistent Windows Server 2022 / Windows 11 machine, shell executor with `pwsh` | `ci-templates/runners/windows-build.ps1` (VS 2022 Build Tools with C++ and Spectre libraries, WDK 10.0.26100, CMake, Python, .NET SDK, Git) |
| `windows-smoke` | Windows VM that is **reset after every job** (the smoke test installs a kernel driver and security product) | Same script with `-SkipToolchain`; reset by snapshot or a fresh VM per job |
| `hyperv` | Hyper-V host driving the `bastion-test` VM | `ci-templates/runners/hyperv-host.md`; in the VM: `verifier /standard /driver BastionDrv.sys`, test signing on, checkpoint `clean` |

Register the runners used by release jobs as **protected**.

## CI/CD variables

| Variable | Where | Purpose |
|---|---|---|
| `VM_USERNAME`, `VM_PASSWORD` | masked, protected | local admin in the Hyper-V test VM |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` | protected | Entra app with a federated credential for this GitLab project (OIDC, no secret) |
| `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE` | protected | Azure Trusted Signing account and certificate profile |
| `CODEQL_ENABLED` | project | `true` to run CodeQL. The CodeQL CLI is free only for open-source code; closed-source use needs a GitHub Advanced Security license. |

## Project settings

* Protected branch `main`: merge through merge requests, *Pipelines must succeed*.
* Protected tags `v*`; only maintainers create them.
* Environment `release`: protected, deployment approval required.
* Pipeline schedule: nightly on `main` (runs `driver:vm` and CodeQL).

## Local equivalents

```powershell
.\scripts\build.ps1 -TestSign                    # full local build (docs: README "Building")
.\scripts\package.ps1 -TestSign                  # what package:msi runs
.\scripts\package.ps1 -Mode cab                  # what release:driver-cab runs
.\scripts\smoke_test.ps1 -Package out\dist\BastionEndpointSecurity-*.msi [-ExpectDriver]   # disposable VM only
```

`python <ci-templates>/scripts/lint_components.py --project .gitlab-ci.yml` checks the
pipeline offline against a local checkout of the components; GitLab's pipeline
editor (*Build > Pipeline editor > Validate*) does the full check.
