# PlugPass

Turn a normal USB flash drive into a security key:

- **Google sign-in** (Brave, Chrome and Edge): plug in the drive, type your PIN, done.
- **Windows sign-in** (local account, planned): plug in the drive and Windows signs you in.

Your normal password keeps working, with or without the drive.

> Status: Google sign-in works (drive + PIN, as a passkey or as a second step). Windows sign-in is
> planned. See [docs/spec.md](docs/spec.md).

## Install (users)

1. Unzip `PlugPass-<version>.zip` anywhere and double-click `PlugPass.exe`.
2. Click **Install**. PlugPass installs for your Windows account only (no administrator rights) into
   `%LOCALAPPDATA%\Programs\PlugPass` and registers itself with Brave, Chrome and Edge.
3. Add the extension (browsers only let the Web Store install extensions automatically):
   open `brave://extensions` (or `chrome://extensions`, `edge://extensions`), turn on
   **Developer mode**, click **Load unpacked** and choose `%LOCALAPPDATA%\Programs\PlugPass\extension`.
   The installer opens that folder for you.

## Use

1. **Set up a drive:** Start menu > **PlugPass**. Pick your USB flash drive, choose a PIN (6+
   characters; letters make it much stronger) and click **Set up drive**. Only a `PlugPass` folder
   is added; your other files stay as they are.
2. **Add it to Google:** Google Account > Security > **Passkeys and security keys** > **Create a
   passkey** > **Use another device**. Type your PIN in the PlugPass window and click **Add**.
   Google holds new keys for a few days unless you approve them with a passkey you already have.
3. **Sign in:** plug in the drive; when Google asks for your passkey or security key, PlugPass asks
   for your PIN.

Good to know:

- The drive works for Google only on the PC where you set it up (a copied drive is useless elsewhere).
- 8 wrong PINs in a row erase the key on the drive. Your password still works; set the drive up again
  and add it to Google again.
- Without the drive, PlugPass stays out of the way and your browser behaves as usual.
- **Uninstall:** if you turned on Windows sign-in, first open PlugPass → **Windows sign-in...** →
  **Turn off for all drives** (that removes the sign-in tile, which needs admin rights). Then
  Settings > Apps > PlugPass. Your drive keeps working for Google after a reinstall. Remove the
  extension from your browser too.

## Saved logins (other sites)

PlugPass → pick the drive → **Saved logins...**.

- **The first time**, type your PIN and choose a **vault passphrase** (12+ characters; common
  passwords are refused; **Suggest** makes five random words). PlugPass shows the passphrase once:
  write it down. **Copy** puts it on the clipboard for 60 seconds.
- **Afterwards** the same button opens the list: search, **Add...**, **Edit...** (the password stays
  hidden until you tick *Show password*) and **Delete**.
- **Filling:** on a site's login form, click the PlugPass icon in the field and pick the account.
  PlugPass fills only the exact site the login was saved for (`https://github.com`, not
  `https://www.github.com`).
- **Saving after sign-in:** when you sign in to a site by typing (and the login form goes away, so
  the sign-in worked), PlugPass asks in its own window: **Save this login for github.com?** or, if
  the password changed, **Update the saved password for ... ?**. Nothing is asked when the login is
  already saved as typed, after a wrong password, or on sign-up and change-password forms. **Not now**
  (the default button) keeps nothing, and PlugPass doesn't ask again on that site until it locks
  (drive pulled, PC locked) or the browser closes. If the saved logins are locked, PlugPass asks for
  your PIN or passphrase only after you click **Save**.

The logins are kept encrypted on the drive (`PlugPass\plugpass.ppvault`, with a backup copy next to
it). On the PC that set up the drive, your PIN opens them. On another PC with PlugPass installed, or if
8 wrong PINs erased the drive's key, the passphrase opens them; after you set the key up again,
PlugPass offers to link it so the PIN works again. A wrong passphrase makes the next try wait longer
(up to 30 seconds). PlugPass can't recover a forgotten passphrase.

### Backup, restore and import

In **Saved logins**:

- **Back up...** saves `PlugPass-backup-<date>.ppbackup` in a folder you choose (another drive, a cloud
  folder; a folder on the PlugPass drive itself gets a warning). The file is encrypted under a new
  **recovery code** of 25 letters and digits, shown once in five groups: write it down with the file's
  date, or **Copy** it into a password manager (the clipboard is cleared after 60 seconds and kept
  out of clipboard history). Don't keep it in a file next to the backup. Each backup has its own code, and nothing is ever overwritten (a second
  backup on the same day is `-2`).
- **Restore...** reads a backup with its recovery code and adds its logins to the drive. For a login
  saved in both (same site and username) the newer password is kept; nothing on the drive is deleted.
  A summary says what was added and updated. Case, spaces and dashes in the code don't matter, and a
  typo is caught before anything is opened.
- **Import...** reads the file from the browser's **Export passwords** (Chrome, Edge or Brave), adds its
  `https://` logins once and skips the rest (`http://`, apps, empty or already saved). PlugPass never
  deletes, moves or copies that file: **delete it yourself afterwards**, since it holds your passwords
  in plain text.

If the PC locks or the drive is pulled while the recovery code is on screen, the window closes and the
code is gone: delete that backup file and make a new one. A `PlugPass-backup-<date>-<letters>.tmp` file
left in the folder (PlugPass was stopped mid-backup) holds nothing usable and can be deleted.

On a new drive, **Restore a backup...** in the first-time window starts the saved logins from a
backup (you still choose a new passphrase). The backup holds only website logins; the Google key and
Windows sign-in are set up again as usual.

## Windows sign-in (local account)

PlugPass → **Windows sign-in...** (one admin prompt) → type your Windows password → **Turn on**. With the
drive plugged in, Windows signs you in and unlocks without typing; without it, your password works as
always. Needs a drive formatted as FAT32 or exFAT. Anyone holding the drive can sign in to this PC as
you, so keep it safe; lost it? **Turn off for all drives**. If the sign-in screen ever misbehaves, see
[docs/windows-signin-recovery.md](docs/windows-signin-recovery.md).

## How it works (short)

- A small **helper app** (`host/`, C#) holds the security-key logic and talks to the drive.
- A **browser extension** (`extension/`) passes Google's security-key requests to the helper app.
- A **Windows sign-in tile** (`credprov/`, later) unlocks your account when the drive is present.

A flash drive is not a hardware key: its files can be copied. PlugPass limits what a copy is worth:
Google needs the PIN, and the Windows sign-in only works on your own PC.

## Requirements

- Windows 10 or 11
- .NET Framework 4.8 (built into Windows)
- Node.js 22+ (only for linting and tests)
- Chrome or Edge 120+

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

CI (`.github/workflows/`) runs lint, build and tests, plus gitleaks, ESLint security rules,
npm audit, zizmor and CodeQL.

## Credits

The passphrase check uses the 10k most common passwords from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT, Copyright (c) 2018 Daniel Miessler);
**Suggest** uses the [EFF Short Wordlist 1](https://www.eff.org/dice) (CC BY 3.0 US, Electronic
Frontier Foundation). See [host/data/README.md](host/data/README.md).
