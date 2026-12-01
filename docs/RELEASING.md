# Releasing

Versions follow Semantic Versioning. `src/common/bastion_version.h` is the single
source of truth; the tag must match it (the `version` job fails otherwise).

## 1. Prepare

```powershell
git switch -c release/1.1.0
.\scripts\bump_version.ps1 1.1.0       # header + CHANGELOG section
```

Edit the new `CHANGELOG.md` section (it becomes the release notes), open a merge
request, and merge it once its pipeline (including `smoke:degraded`) is green.
Run the nightly pipeline manually on `main` if `driver:vm` has not passed since the
last driver change.

## 2. Tag

```powershell
git switch main; git pull
git tag v1.1.0                         # release candidates: v1.1.0-rc.1
git push origin v1.1.0
```

The tag pipeline builds and tests, and `release:driver-cab` produces
`BastionDrv-<version>.cab` (artifact).

## 3. Attestation-sign the driver (manual, outside CI)

1. Download the CAB artifact and sign it with the company's **EV code-signing
   certificate** (hardware token, so this step stays manual):
   ```powershell
   signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /a BastionDrv-1.1.0.<build>.cab
   ```
2. Submit it in Microsoft Partner Center (*Hardware > Submit new hardware*), requesting
   Windows 10 and Windows 11 x64 attestation signing.
3. Download the signed package and upload the signed driver to the project's package
   registry, under the tag name:
   ```powershell
   $h = @{ "PRIVATE-TOKEN" = "<token with api scope>" }
   Invoke-RestMethod -Method Put -Headers $h -InFile .\signed\BastionDrv.sys `
     "https://gitlab.example.com/api/v4/projects/<project id>/packages/generic/bastion-driver/v1.1.0/BastionDrv.sys"
   ```

## 4. Build, sign and publish

1. In the tag pipeline, run the manual job **`release:msi`**. It needs approval for the
   protected `release` environment. It downloads the driver, checks it carries
   Microsoft's signature, builds the MSI and signs binaries and MSI with Azure Trusted
   Signing (OIDC, no stored keys).
2. `smoke:release` installs that MSI on a clean VM with `-ExpectDriver`: the
   attestation-signed driver loads without test signing.
3. `release:publish` uploads MSI, symbols, SBOM and `SHA256SUMS.txt` to the package
   registry `bastion-endpoint-security/<version>` and creates the GitLab Release with
   the CHANGELOG notes.

## Hotfixes

Branch `release/1.1.x` from the tag, fix, bump to `1.1.1`, merge back to `main`
as well, and tag from the release branch (protect `release/*` branches too).
