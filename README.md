# PlugPass

Turn a normal USB flash drive into a key for:

- Google sign-in (Brave, Chrome and Edge): plug in the drive, type your PIN, done.
- Windows sign-in (local account): with the drive plugged in, Windows signs you in by itself. One
  drive can do this on up to 8 of your PCs.
- Saved logins for any website: kept encrypted on the drive, filled with one click, saved after you
  sign in, with backups under a recovery code.

Your normal passwords keep working, with or without the drive.

> Status: 1.2.0. All three work and are tested on the owner's PC. See [CHANGELOG.md](CHANGELOG.md)
> and the plan in [docs/spec.md](docs/spec.md).

## Install and use

Download `PlugPass-1.2.0.zip` from the GitHub Releases page, unzip it, run `PlugPass.exe` and click
**Install**, then load the extension in your browser. Upgrading from 0.3.0: run the new `PlugPass.exe`,
click **Update**, then reload the extension.

Step-by-step instructions for installing, upgrading, setting up a drive, saved logins, backups,
Windows sign-in, recovery and uninstalling: [the user guide](docs/user-guide.md). If the Windows
sign-in screen ever misbehaves: [docs/windows-signin-recovery.md](docs/windows-signin-recovery.md).

## How it works (short)

- A small helper app (`host/`, C#) holds the security-key logic, the saved logins and the windows
  where you type your PIN. It talks to the drive.
- A browser extension (`extension/`) passes Google's security-key requests and login-form requests to
  the helper app. Pages never see the PIN or the saved logins of other sites.
- A Windows sign-in tile (`credprov/`, C++) signs you in when the drive is present.

A flash drive is not a hardware key: its files can be copied. PlugPass limits what a copy is worth:
Google needs the PIN, the Windows sign-in only works on the PCs you turned it on for, and the saved logins need the PIN
on your PC or the passphrase anywhere else.

## Requirements

- Windows 10 or 11, with .NET Framework 4.8 (built into Windows)
- Brave, Chrome or Edge 120+
- To build: Visual Studio 2022 Build Tools (C++ workload) for the sign-in tile; Node.js 22+ for
  linting and tests

## Develop

```powershell
npm ci           # once: lint tools (ESLint, Prettier)
.\lint.ps1       # C# warnings as errors, ESLint + security rules, Prettier, text checks
.\build.ps1      # bin\PlugPass.exe, bin\test\PlugPass.exe, bin\extension\, dist\PlugPass-<version>.zip
.\test.ps1       # JavaScript + PowerShell tests (fake drives only)
```

Security checks:

```powershell
npm audit                  # dependency vulnerabilities
pre-commit install         # gitleaks, private keys, large files, JSON/YAML, zizmor, lint on every commit
```

CI (`.github/workflows/`) runs lint, build and tests, plus gitleaks, ESLint security rules, npm audit,
zizmor and CodeQL. Pushing a `v<version>` tag runs `release.yml`, which builds and tests everything
again and publishes the zip and its SHA-256 as a GitHub Release.

## Credits

The passphrase check uses the 10k most common passwords from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT, Copyright (c) 2018 Daniel Miessler);
Suggest uses the [EFF Short Wordlist 1](https://www.eff.org/dice) (CC BY 3.0 US, Electronic Frontier
Foundation). See [host/data/README.md](host/data/README.md).
