# Phase 10 manual test: upgrade your PC from 0.3.0 to 1.0.0

The automated tests cover the upgrade with fake data. They build 0.3.0 and the phase 7-9 builds from
history, let each write a drive key, security keys, a vault, a backup and a Windows sign-in, and check
that 1.0.0 reads it all. They also install 1.0.0 over a running 0.3.0 helper and update a sign-in
tile that another process has loaded. This test checks what only your real PC can answer: your
installed 0.3.0, Brave running with the helper open, your drive, your Google account and your
Windows sign-in.

You type your PIN, passphrase, Windows password and recovery codes only in PlugPass's own windows or
on the Windows sign-in screen. Never paste them into a chat or a terminal. **Don't screenshot** the
recovery-code window (step 7).

Before you start: your normal Windows password and Google password work as always. If anything below
goes wrong, they still sign you in. For the sign-in screen, keep
[windows-signin-recovery.md](windows-signin-recovery.md) at hand (on your phone).

## 1. Build the release zip

In your project folder, on branch `phase10-release`:

```powershell
.\build.ps1
```

```powershell
Get-FileHash dist\PlugPass-1.0.0.zip
```

Write down the first 8 characters of the hash. Unzip `dist\PlugPass-1.0.0.zip` to a new folder, for
example `Downloads\PlugPass-1.0.0`.

## 2. Check what is installed now (read-only)

```powershell
& "$env:LOCALAPPDATA\Programs\PlugPass\PlugPass.exe" version | Out-String
```

Expected: `PlugPass 0.3.0`. (`| Out-String` matters: PlugPass.exe is a windowed app, so without a
pipe PowerShell shows nothing.) Leave Brave open, with a tab where PlugPass filled a login before (so the
helper is running).

## 3. Upgrade while Brave is open

1. Double-click `PlugPass.exe` in the unzipped folder. If Windows shows *Windows protected your PC*:
   *More info* → *Run anyway*.
2. Expected: PlugPass setup says "Update PlugPass on this PC to this version?". Click **Update**.
3. Expected: a "PlugPass installed" message, and the extension folder opens. No error about a file in
   use.
4. Check the version (read-only):

   ```powershell
   & "$env:LOCALAPPDATA\Programs\PlugPass\PlugPass.exe" version | Out-String
   ```

   Expected: `PlugPass 1.0.0`. *Settings* → *Apps* → *PlugPass* shows version 1.0.0.

## 4. The reload reminder, then reload

1. **Before** reloading the extension, sign in to Google with the drive (or click the PlugPass icon on
   a login form). Expected: the PIN window shows one extra orange line: "Reload the PlugPass extension
   in your browser's extensions page." Cancel.
2. Open `brave://extensions` and click *Reload* (the round arrow) on the PlugPass card.
3. Do step 1 again. Expected: no reload line any more.

## 5. Update the Windows sign-in tile

1. Start menu → **PlugPass**. Expected: a row "The Windows sign-in tile is from an older PlugPass.
   Update it?".
2. Click **Update** and approve the Windows prompt. Expected: the row goes away, no error.
3. Close PlugPass setup and open it again: no row.
4. Lock the PC (Win+L) with the drive plugged in. Expected: it unlocks by itself as before. Unplug the
   drive, lock again, and unlock with your password.

## 6. Google and saved logins with 1.0.0

1. Sign out of Google in a private window, then sign in with the drive: your PIN in PlugPass's window
   → **Sign in**. Expected: signed in.
2. On GitHub (or the site you used in phase 8), sign out and click the PlugPass icon in the login form.
   Expected: one PIN window, then it fills.
3. Sign in on a site where you have no saved login yet, or change a test password. Expected: "Save this
   login for ...?". **Not now** keeps nothing.

## 7. A backup with 1.0.0

**Don't screenshot this window.** Start menu → **PlugPass** → your drive → **Saved logins...** →
**Back up...** → a folder not on the drive. Write the code down, then **I've written it down**.
**Restore...** → that file and its code. Expected: "Added 0, updated 0, already up to date N, skipped
0." and "Nothing on the drive was changed."

## 8. Tell me

For each step: pass, or what you saw instead (the exact message helps). Also the first 8 characters of
the hash from step 1. I then check read-only that the install folder holds no `PlugPass.old-*.exe`
left over (the next start of the installed copy removes it), and that the versions match.

Optional clean-up from phase 1 (decision 4): if Google still lists the phase 1 test passkey under
*Security* → *Passkeys and security keys*, remove it there, then delete
`%LOCALAPPDATA%\PlugPass\spike-master.bin` yourself. PlugPass doesn't delete it.

## Results

**2026-11-30, the owner's PC, Brave open, the owner's drive:** steps 1 and 3-7 pass: the upgrade
from 0.3.0 with the browser's helper running, the reload line until the extension was reloaded, the
sign-in tile update (and Win+L with and without the drive), Google sign-in, fill and save offer,
and a backup plus restore with "Nothing on the drive was changed.".

Step 2 showed no output: the command lacked `| Out-String` (PlugPass.exe is a windowed app, so
PowerShell doesn't show its output without a pipe). A mistake in these steps, not in PlugPass;
fixed above.

Read-only checks afterwards (2026-11-30): `PlugPass.exe version | Out-String` prints
`PlugPass 1.0.0`; the file version is 1.0.0.0; the Settings > Apps entry shows 1.0.0; the installed
extension's manifest is 1.0.0; no `PlugPass.old-*.exe` left in the install folder.
