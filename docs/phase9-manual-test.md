# Phase 9 manual test: backup, restore and import

The automated tests cover the backup format (checked both ways against Node's own crypto), the
recovery code, the merge, the CSV import and cut-off writes, all with fake drives and fake logins.
This test checks what only your real drive, a real folder and a real browser export can answer.

You type your PIN, passphrase and recovery codes only in PlugPass's own windows. Never paste them into
a chat or a terminal. Write the recovery code on paper.

## 1. Build and open Saved logins

In your project folder, on branch `phase9-backup`:

```powershell
.\build.ps1
```

```powershell
.\bin\PlugPass.exe
```

Pick your PlugPass drive → **Saved logins...** → your PIN. Expected: the list as before, and three new
buttons under **Delete**: **Back up...**, **Restore...**, **Import...**.

## 2. Back up

1. **Back up...** → choose a folder that is **not** on the PlugPass drive (for example a new folder
   `PlugPass backups` in Documents, or a second USB drive).
2. Expected: a window "Write down the recovery code" with 25 characters in five groups, the file name
   `PlugPass-backup-<today>.ppbackup`, and a **Copy** button (Ctrl+C in the code box itself does nothing).
   Don't screenshot or paste the code anywhere but your password manager or paper.
3. Write the code down with the date, then **I've written it down**. The status line says "Backed up N
   logins to PlugPass-backup-<today>.ppbackup."
4. **Back up...** again to the same folder: a new code, and the file is `...-2.ppbackup` (the first one
   is still there).
5. **Back up...** to a folder on the PlugPass drive: a warning that the backup would be lost with the
   drive; choose **No**.

## 3. Restore onto a spare drive (or a test folder)

Use a spare USB drive you can wipe, set up as a PlugPass drive in PlugPass setup first (its own PIN).
If you have no spare drive, skip to step 4: the automated tests cover a fresh drive.

1. PlugPass → pick the spare drive → **Saved logins...** → the first-time window.
2. **Restore a backup...** → **Browse...** → the first backup file → type the code with one character
   wrong → **Restore**. Expected: "That recovery code has a typo ..." and nothing changes.
3. Type it right (lower case and without dashes is fine) → **Restore**. Expected: the window says
   "Create will also restore N logins from PlugPass-backup-<today>.ppbackup."
4. Type the spare drive's PIN and a new passphrase (twice) → **Create and restore**. Expected: the
   passphrase window, then "Added N, updated 0, already up to date 0, skipped 0."
5. In the list, open GitHub's login with **Edit...** and check the username. In the browser, with the
   spare drive plugged in instead of your usual one, fill GitHub's login form from PlugPass.

## 4. Restore onto your own drive (nothing should change)

1. Back on your usual drive, **Saved logins...** → **Restore...** → the first backup and its code.
2. Expected: "Added 0, updated 0, already up to date N, skipped 0. Nothing on the drive was changed."
3. Try the second backup's file with the first backup's code: "That recovery code doesn't open this
   backup ...".

## 5. Import from Brave

If you'd rather not export real passwords, use a new Brave profile (profile menu → Add) that holds
only a test login: Password Manager → Add, site `https://example.com`, username `plugpass-test`, any
password.

1. Brave → Password Manager → Settings → **Export passwords** → save `Brave Passwords.csv` somewhere
   you'll find it.
2. PlugPass **Saved logins...** → **Import...** → that file. Expected: "Added N. Skipped M: ..." and
   "Delete Brave Passwords.csv now: it holds your passwords in plain text."
3. **Import...** the same file again: "Added 0. Skipped ...: ... already saved ...".
4. Delete the CSV yourself (and empty the Recycle Bin).
5. If you added the test login, delete it in Brave and in PlugPass.

## 6. What I check afterwards (read-only)

Tell me when you're done. I check, without opening anything: the backup files' names and sizes, that
the CSV is gone, and that the vault and its `.bak` on the drive have their usual layout. I never read
the recovery code, the passphrase or the logins.

## Results

| Step | Result | Notes |
|---|---|---|
| 1 Build, buttons | Pass | Back up..., Restore..., Import... under Delete |
| 2 Back up | Pass | Code shown once; Ctrl+C blocked. The first code was shared in a screenshot, so that file was deleted and a new backup made (`-2`: nothing overwritten). Led to the Copy button (decision 3 changed). Same-drive warning not tried by hand (covered by code review only) |
| 3 Restore onto a spare drive | Pass | Typo caught; "Create will also restore 2 logins"; "Added 2, updated 0, already up to date 0, skipped 0"; drive layout checked read-only (vault, .bak, no .tmp). Filling GitHub from the spare drive not confirmed |
| 4 Restore onto your own drive | Pass | Typo message; "Added 0, updated 0, already up to date 2, skipped 0. Nothing on the drive was changed." |
| 5 Import from Brave | Pass | "Added 134. Skipped 44: 2 already saved, 39 not https, 3 without a username or password."; again: "Added 0. Skipped 178: 136 already saved, ..."; delete notice shown |

Tested 2026-11-29 by the owner. The new backup after the import was skipped: the only backup holds the
2 logins from before it, so make a new one.
