# CI/CD quick start

How to set up and use Bastion's GitLab pipeline day to day. For the full job list,
runners and variables see [CI.md](CI.md); for releases see [RELEASING.md](RELEASING.md).

## How it fits together

* **ci-templates**: a separate GitLab project holding the shared pipeline
  components (build, package, sign, smoke test, driver VM test, CodeQL, release).
* **Bastion** [`.gitlab-ci.yml`](../.gitlab-ci.yml): includes those components (`@1`) and
  adds the Linux Sigma/YARA job. The project only supplies the scripts the
  components call: `scripts/package.ps1`, `scripts/smoke_test.ps1`, the `ci-windows`
  CMake preset, `.ci/vcpkg-tag`, and the version in `src/common/bastion_version.h`.

## One-time setup

1. **Templates**: push `ci-templates` to GitLab in Bastion's top-level group, enable
   *Settings > General > CI/CD Catalog resource*, and tag it `1.0.0`.
2. **Runners**:

   | Tag | Machine | How |
   |---|---|---|
   | `windows-build` | Persistent Windows build machine | `ci-templates/runners/windows-build.ps1 -GitLabUrl … -RunnerToken …` |
   | `windows-smoke` | Windows VM reset after every job | Same script with `-SkipToolchain` |
   | `hyperv` | Hyper-V host with the `bastion-test` VM | `ci-templates/runners/hyperv-host.md` |

   Linux jobs use GitLab's shared runners.
3. **Variables** (*Settings > CI/CD > Variables*, protected):
   * `VM_USERNAME`, `VM_PASSWORD` (masked): admin account in the test VM.
   * For releases: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `TRUSTED_SIGNING_ENDPOINT`,
     `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE`.
   * Optional: `CODEQL_ENABLED=true`. Check the CodeQL license first: it's free only for open-source code.
4. **Project settings**: protect `main` (merge requests only, *Pipelines must
   succeed*), protect tags `v*`, create a protected environment `release` with
   approval, and add a nightly pipeline schedule on `main`.

## Daily use

* **Open a merge request.** The pipeline runs the rule tests, secret detection, the
  Windows build with unit tests, a test-signed MSI, and the smoke test in degraded
  mode (without the driver). Test results appear in the merge request. The MSI is
  an artifact of `package:msi`, together with `BastionTestSigning.cer` and
  `Enable-TestSigning.ps1` for installing it on a test VM.
* **Merge** once the pipeline is green.
* **Nightly**: the schedule also runs `driver:vm`, the smoke test with the kernel driver
  loaded and Driver Verifier on. On a failure or crash, download `out/driver-vm/`
  (logs and minidumps) from the job artifacts. To run it on demand, start the manual
  `driver:vm` job on `main`, or click *Run pipeline*.

## Releasing (summary)

1. `.\scripts\bump_version.ps1 1.1.0`, edit `CHANGELOG.md`, then merge.
2. `git tag v1.1.0; git push origin v1.1.0`. The pipeline checks the tag against
   the version and builds the driver CAB.
3. Sign the CAB with the EV certificate, submit it to Partner Center, and upload the
   signed `BastionDrv.sys` to the package registry under `bastion-driver/v1.1.0/`.
4. Run the manual job `release:msi` (needs approval). The smoke test and publishing
   follow automatically and create the GitLab Release.

## Running the same steps locally

```powershell
.\scripts\build.ps1 -TestSign          # full build + MSI
.\scripts\package.ps1 -TestSign        # what package:msi runs
.\scripts\package.ps1 -Mode cab        # what release:driver-cab runs
```

`smoke_test.ps1` installs the product and a kernel driver, so run it only on a
disposable VM.

## When something fails

| Symptom | Likely cause |
|---|---|
| `builtin-baseline … is not the commit of vcpkg tag` | `.ci/vcpkg-tag` and `vcpkg.json` were updated separately. Set both to the same vcpkg release. |
| `tag v… does not match version` | Tag pushed without running `bump_version.ps1`. Delete the tag and fix the version. |
| Jobs stuck in *pending* | No online runner with that tag (`windows-build`, `windows-smoke`, `hyperv`). |
| `driver:vm` says Driver Verifier is not configured | The VM checkpoint was taken before running `verifier /standard /driver BastionDrv.sys`. |
| `release:msi`: driver not signed by Microsoft | The attested driver wasn't uploaded, or the wrong file was uploaded (step 3 above). |
| Pipeline can't find a component | ci-templates isn't in Bastion's top-level group or has no `1.x` tag. Adjust the `include:` paths. |
