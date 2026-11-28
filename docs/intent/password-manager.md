# Intent: passwords for any website, on the PlugPass drive

Confirmed with the owner on 2026-11-28. Adds to [usb-security-key.md](usb-security-key.md); the Google
security key and Windows sign-in stay as they are.

- **Outcome:** the PlugPass drive also becomes a password manager for any website.
- **User:** the owner, in Chrome, Edge or Brave on Windows. The drive works on any Windows PC with
  PlugPass installed; the PIN protects it, not the PC.
- **Unlock:** typed once in the helper app's own window after the drive is plugged in: the existing
  PlugPass PIN on the PC that set up the drive, a passphrase (12+ characters) on any other PC (decided
  2026-11-28, since a PIN alone can be guessed offline from a copied drive). Unlocked until the drive is
  removed or the PC is locked. 8 wrong PINs still wipe the key file.
- **Saving:** after a manual sign-in, PlugPass offers to save the login (or update it if the password
  changed). Accounts can also be added, edited and deleted in the PlugPass window. One-time import from
  the browser's exported passwords file.
- **Filling:** a PlugPass icon in the username field. Click: one account fills at once; several show a
  list to pick from. Only on the exact site the login was saved for (origin from the browser, never the
  page). Never fills on page load, never submits the form.
- **Backup:** an encrypted copy of the vault in a place the owner chooses (second drive, cloud folder),
  protected by a separate recovery password written down once; restorable onto a new drive.
- **Success:** save a real login on a test site, then on one of the owner's sites; unplug and replug,
  then one PIN and one click signs in; choose between two accounts on one site; a backup restores onto a
  fresh drive.
- **Constraint:** passwords never in plain text on disk, in logs, on a command line or in a URL. File
  format changes get a version number and existing drives keep working without re-setup. The extension's
  permissions are the minimum that filling on any site needs, and a test checks them.
- **Out of scope (for now):** Firefox, phones, sync between drives, sharing passwords, a password
  generator, credit cards and addresses, TOTP codes.
