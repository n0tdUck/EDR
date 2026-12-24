# Building and testing on a VM

Test builds and automated tests run on a separate Windows VM. `scripts/Build-OnVm.ps1` sends the
current code there over SSH, including uncommitted changes, and runs `scripts/build.ps1` and the
rule tests. The results come back to `out\dist`. Published releases are still built by GitHub Actions.

```powershell
.\scripts\Build-OnVm.ps1 -BuildNumber 12                  # driver, programs, tests and MSI
.\scripts\Build-OnVm.ps1 -Steps configure,build,test      # compile and test only
.\scripts\Build-OnVm.ps1 -Clean                           # ignore earlier build output
```

A failed build, test or transfer ends the script with an error. It never builds on your own
computer instead. The full output is in `out\dist\build-vm.log`.

A new build number is compiled into every program, so it rebuilds all of them. Keep the same
`-BuildNumber` while working on a change to make repeat builds much faster. The first build on a new
VM also compiles the vcpkg libraries once, which takes much longer.

If the code cannot be packed, antivirus software on your computer may be blocking
`rules\yara\scripts.yar` or `tests\yara_tests.py`: they contain malware test patterns.

## Rules for the build VM

* Never run malware on it: whoever controls the VM controls the builds.
* Keep secrets off it: no update signing key, GitHub login or private SSH key.
* Do not install Bastion on it. Try installers on another disposable VM.

## Setting up a VM

Windows 10 or 11 x64 with about 30 GB free, an SSH server and an administrator account that signs
in with a key. Install, in these versions or newer:

| Tool | Notes |
|---|---|
| Visual Studio 2022 Build Tools | Components: `Workload.VCTools`, `VC.Tools.x86.x64`, `VC.Runtimes.x86.x64.Spectre`, `Windows11SDK.26100`, `Component.Microsoft.Windows.DriverKit.BuildTools` |
| Windows Driver Kit 10.1.26100 | Install after Visual Studio |
| CMake 4.1, Git, Python 3 with `pyyaml` | On the machine `Path` |
| .NET SDK 9 and WiX 5.0.2 | See *Building* in the [README](../README.md#building) |
| vcpkg in `C:\Build\vcpkg` | The release whose commit is `builtin-baseline` in `vcpkg.json`; run `bootstrap-vcpkg.bat` |

Create the test certificate once, in the **machine** store. An SSH session that signed in with a key
cannot use private keys from the user's store:

```powershell
New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Bastion Endpoint Security Test Signing" `
    -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(5)
```

Each build VM has its own certificate. Machines that install its builds must trust it once: run
`Enable-TestSigning.ps1` with the `BastionTestSigning.cer` from `out\dist`.

On your own computer, add the VM to `~\.ssh\config` and accept its host key once, after comparing
the fingerprint with the one shown on the VM:

```
Host bastion-build
    HostName <address of the VM>
    User <account>
```
