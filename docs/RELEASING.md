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

## Automatic updates (GitHub)

Independent of the tagged releases above, `.github/workflows/build.yml` publishes every push to
the default branch that passes all tests: release `v<version>.<run number>` with the MSI, the
signed `update.json`, checksums and the test certificate. The **Update** button installs the
release marked *latest*. Pull requests and other branches are built but never published.

The MSI version has room for run numbers up to 999 per patch version; the build stops with a
message when it is time to run `scripts/bump_version.ps1`.

### Creating the update key (once)

Agents install only packages signed with the update key. With `gh` signed in as a repository admin:

```powershell
.\scripts\New-UpdateKey.ps1 -BackupFile E:\bastion-update-key.txt
```

This stores the private key as the secret `UPDATE_SIGNING_KEY` of the environment
`update-publish`, which only the default branch can use, and writes the public key to
`src/common/update_key.h`. Commit that file and keep the backup offline.

### Changing the update key

1. Put the new public key in `BST_UPDATE_KEY_NEXT`, and publish while still signing with the old key.
2. When all PCs have that version, replace the secret, move the new key to `BST_UPDATE_KEY_PRIMARY`
   and empty `BST_UPDATE_KEY_NEXT`.

If the key is lost, PCs need one update by hand. If it leaks, change it at once: whoever has it
and can publish releases in the repository can install software on every PC.

## Hotfixes

Branch `release/1.1.x` from the tag, fix, bump to `1.1.1`, merge back to `main`
as well, and tag from the release branch (protect `release/*` branches too).
