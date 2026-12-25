# Changelog

All notable changes to PlugPass. Versions follow [Semantic Versioning](https://semver.org/).

## 1.2.1 - 2026-12-26

- **Fixed:** with the drive plugged in, connecting to that PC with Remote Desktop dropped after a few seconds:
  the drive signed the PC's own screen back in and took the session. The drive now signs nobody in while
  Remote Desktop is in use.

## 1.2.0 - 2026-12-25

- **One drive, several PCs:** the same drive can sign you in to Windows on up to 8 of your PCs. Turn it on
  once on each PC. The Windows sign-in window lists them, and "Remove..." takes one off the drive.
- **Fixed:** with a drive that only signed in to another PC, the window said Windows sign-in was ON, and
  "Turn off" deleted the other PC's key.
- **Fixed:** "Turn off" after pulling the drive out said off, but the drive could still sign in.
- "Turn off for all drives" now works even when the plugged-in drive can't be read or changed.
- An update of a drive's Windows sign-in that was cut off can no longer leave an old copy of the drive working.
- The drive gets a new file, `windows.keys`. Drives from 1.1.1 and older keep working as they are, and move
  to the new file when you click "Update" on their PC.

## 1.1.1 - 2026-12-10

- **Saved logins on small screens:** at 150% display scale on a 1366x768 screen the window no longer
  runs off the bottom of the screen; Close, Check now and every button stay reachable (the buttons
  beside the list scroll when there isn't room for all of them).

## 1.1.0 - 2026-12-09

- **Site checks:** Saved logins can mark the logins whose website seems to be gone (no answer on 3
  days over at least 2 weeks), so you can tidy them up. Off until you turn it on: "Check now", or a
  weekly check while your logins are unlocked. It sends one DNS lookup and one request per site, never
  usernames or passwords, never contacts sites on your own network, and never deletes a login. The
  setting and history are kept encrypted on the drive in `plugpass.ppsites`; the vault's format is
  unchanged, and PlugPass 1.0.0 ignores the new file.

## 1.0.0 - 2026-11-29

Saved logins for any website, on the same USB drive.

- **Saved logins:** a vault on the drive (`plugpass.ppvault`), opened with your PlugPass PIN on this PC
  or with its passphrase on any PC. The PlugPass icon in a website's login form fills a saved login with
  one click; the PIN is asked once and forgotten when the drive is unplugged or the PC is locked.
- **Save after login:** after you sign in on a website, PlugPass offers to save or update the login in
  its own window.
- **Backup, restore and import:** "Back up..." writes a `PlugPass-backup-<date>.ppbackup` file locked
  with a recovery code; "Restore a backup..." merges it onto this or a new drive; Chrome, Edge, Brave and
  Firefox password exports (CSV) can be imported.
- **Upgrading from 0.3.0:** installing over the installed copy works while the browser has PlugPass
  open. Drives, Google security keys, the Windows sign-in and the formats on the drive are unchanged.
  The PIN window reminds you to reload the extension once after upgrading, and the setup window offers
  to update the Windows sign-in tile when it is from an older version.
- A new PIN of only digits needs at least 8 digits (6 characters with letters, as before). A drive
  set up with 0.3.0 keeps its PIN.
- The security key works on Google only: the webauthn.io test site from phase 1 is no longer in the
  extension or the helper app.
- Removed the phase 1 and phase 6 test code (the "move the phase 6 test logins" offer).

## 0.3.0 - 2026-11-24

- **Google:** a USB flash drive is a security key for Google sign-in, behind a PIN typed in PlugPass's
  own window. Passkeys are stored on the drive. Eight wrong PINs in a row erase the key.
- **Windows sign-in:** with the drive plugged in, the PlugPass tile signs you in to your local account.
  Your password always keeps working.
- Per-user installer (no administrator rights, except for the Windows sign-in tile) and uninstaller in
  Settings > Apps.
