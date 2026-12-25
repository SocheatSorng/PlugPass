# PlugPass user guide

PlugPass turns a normal USB flash drive into a key for three things:

- Google sign-in in Brave, Chrome or Edge: plug in the drive, type your PIN, done.
- Windows sign-in (local account): with the drive plugged in, Windows signs you in by itself.
- Saved logins for any website: your usernames and passwords, kept encrypted on the drive and
  filled with one click.

Your normal passwords always keep working, with or without the drive.

In this guide, PlugPass's own buttons and messages are in **bold**; menus and buttons of your browser
and of Windows are in *italics*.

## Contents

1. [Install](#1-install)
2. [Upgrade from an older version](#2-upgrade-from-an-older-version)
3. [Set up a drive](#3-set-up-a-drive)
4. [Google sign-in](#4-google-sign-in)
5. [Saved logins](#5-saved-logins)
6. [Back up, restore and import](#6-back-up-restore-and-import)
7. [Windows sign-in](#7-windows-sign-in)
8. [If something goes wrong](#8-if-something-goes-wrong)
9. [Uninstall](#9-uninstall)

## 1. Install

You need Windows 10 or 11 and Brave, Chrome or Edge.

1. Download `PlugPass-1.2.1.zip` from the project's GitHub *Releases* page. Next to it is
   `PlugPass-1.2.1.zip.sha256`: to check the download, open PowerShell in your Downloads folder and run
   `Get-FileHash PlugPass-1.2.1.zip`; the hash must match the one in that file (and in the release
   notes).
2. Unzip it anywhere (right-click → *Extract All...*) and double-click `PlugPass.exe`.
   PlugPass isn't code-signed, so Windows may show *Windows protected your PC*: click *More info* →
   *Run anyway*.
3. PlugPass setup opens and says **PlugPass isn't installed on this PC yet.** Click **Install**.
   PlugPass installs for your Windows account only (no administrator rights) into
   `%LOCALAPPDATA%\Programs\PlugPass`, registers itself with Brave, Chrome and Edge, and adds
   **PlugPass** to the Start menu. It then opens the folder that holds the extension.
4. Add the extension to your browser (browsers only let their web store install extensions by
   themselves): open `brave://extensions` (or `chrome://extensions`, `edge://extensions`), turn on
   *Developer mode*, click *Load unpacked* and choose `%LOCALAPPDATA%\Programs\PlugPass\extension`.

You can delete the zip and the unzipped folder afterwards.

## 2. Upgrade from an older version

Your drives, Google keys, saved logins, backups and the Windows sign-in all keep working: an upgrade
changes nothing on the drive.

1. Unzip the new version and double-click its `PlugPass.exe` (see [Install](#1-install), steps 1-2).
2. PlugPass setup asks **Update PlugPass on this PC to this version?** Click **Update**. This works
   while your browser is open.
3. Reload the extension: open `brave://extensions` (or `chrome://extensions`, `edge://extensions`)
   and click *Reload* (the round arrow) on the PlugPass card. Browsers don't update an unpacked
   extension by themselves. Until you do, the PIN window reminds you: **Reload the PlugPass extension
   in your browser's extensions page.**
4. If you use Windows sign-in, PlugPass setup (Start menu → **PlugPass**) may say **The Windows
   sign-in tile is from an older PlugPass. Update it?** Click **Update** and approve the Windows prompt
   (it needs administrator rights). The old tile keeps working until you do.

## 3. Set up a drive

Start menu → **PlugPass**. Pick your USB flash drive, choose a PIN and click **Set up drive**.

- The PIN has at least 6 characters, or at least 8 if it is only digits; letters make it much
  stronger. (A drive set up with an older PlugPass keeps its PIN; the rule applies when you choose
  a new one.)
- Only a `PlugPass` folder is added to the drive; your other files stay as they are.
- 8 wrong PINs in a row erase the key on the drive. PlugPass can't recover a forgotten PIN. Your
  passwords keep working; set the drive up again and add it to Google again. Saved logins on the
  drive still open with their passphrase.
- **Change PIN...** changes it (you need the current PIN).
- The drive's Google key works only on the PC where you set it up: a copy of the drive can't use it
  elsewhere. Windows sign-in can be turned on for [more PCs](#7-windows-sign-in).
- Keep the drive apart from the PC, for example on your keyring rather than in the laptop bag. The
  8-try limit protects against someone with only the drive. Someone who has the drive and can use
  your Windows account on that PC (with Windows sign-in turned on, the drive alone signs them in) can
  try PINs without that limit, so a long PIN with letters is what protects your saved logins then.

## 4. Google sign-in

Add the drive to your Google account (once): Google Account → *Security* → *Passkeys and security
keys* → *Create a passkey* → *Use another device*. Type your PIN in the PlugPass window and click
**Add**. Google may hold a new key for a few days unless you approve it with a passkey you already
have.

Sign in: plug in the drive. When Google asks for your passkey or security key, PlugPass's window
names the site: check that it is the one you are signing in to, type your PIN and click **Sign in**.

- **Use another key** lets the browser handle it as usual (a phone, another security key).
- Without the drive, PlugPass stays out of the way and the browser behaves as usual.
- The PIN is only ever typed in PlugPass's own window, never in a web page.

## 5. Saved logins

Start menu → **PlugPass** → pick the drive → **Saved logins...**.

The first time, type your PIN and choose a **vault passphrase**: at least 12 characters, and common
passwords are refused. **Suggest** makes five random words. PlugPass shows the passphrase once: write it
down and keep it safe. **Copy** puts it on the clipboard for 60 seconds. On a new drive, **Restore a
backup...** in this window starts the saved logins from a backup (see
[Back up, restore and import](#6-back-up-restore-and-import)).

Afterwards the same button opens the list: search, **Add...**, **Edit...** (the password stays hidden
until you tick **Show password**) and **Delete**.

Filling: on a website's login form, click the PlugPass icon in the username or password field and
pick the account. The first time after plugging in the drive, PlugPass asks for your PIN. PlugPass fills
only the exact site a login was saved for (`https://github.com`, not `https://www.github.com` and never
`http://`).

Saving after you sign in: when you sign in to a site by typing (and the login form goes away, so
it worked), PlugPass asks in its own window: **Save this login for** the site, or **Update the saved
password for** it when the password changed. **Not now** (the default) keeps nothing, and PlugPass
doesn't ask again on that site until it locks. Nothing is asked after a wrong password, on sign-up and
change-password forms, or when the login is already saved as typed.

Locking: PlugPass forgets the unlocked logins when you pull the drive, lock the PC or close the
browser. The next fill asks for your PIN again.

On another PC with PlugPass installed (or after 8 wrong PINs erased the drive's key), your
passphrase opens the saved logins instead of the PIN. After you set the key up again on your own PC,
PlugPass offers to link it so the PIN works again. A wrong passphrase makes the next try wait longer
(up to 30 seconds). PlugPass can't recover a forgotten passphrase.

The logins are kept encrypted on the drive in `PlugPass\plugpass.ppvault`, with a backup copy next to
it.

### Site checks: which saved sites still exist?

Sites close down and domains lapse. PlugPass can mark the logins whose site seems to be gone, so you
can tidy them up. It is off until you turn it on, and it never deletes or changes a login.

- **Check now** checks every saved site once. **Check every week whether saved sites still exist
  (while unlocked)** checks again every 7 days, quietly, while your logins are unlocked and the
  browser is open.
- A site that didn't answer on 3 different days over at least 14 days shows **Looks gone since** the
  day it first failed, and a line above the list says how many **sites look gone**. **Show only
  those** lists just them. Open the site yourself before you delete its login: a filtering DNS
  service, a blocked network or a long outage can make a live site look gone for a while.
- One answer from the site clears the mark. A check that couldn't reach the internet marks nothing.
- Sites on your own network (a router at `https://192.168.1.1`, `https://nas.local`) and odd ports
  show **Not checked** and are never contacted.
- Privacy: each check asks your DNS provider and each saved site whether the site exists, so they
  learn that this PC knows that site. It never sends your usernames or passwords, cookies or anything
  else.

The setting and the check history are kept encrypted on the drive in `PlugPass\plugpass.ppsites`, so
they follow the drive to other PCs. They are not part of backups. If the drive is pulled out while you
change the vault passphrase, site checks may start again from off.

## 6. Back up, restore and import

A backup protects your saved logins if the drive is lost or breaks. In **Saved logins**:

- **Back up...** saves `PlugPass-backup-<date>.ppbackup` in a folder you choose: another drive or a
  cloud folder (a folder on the PlugPass drive itself gets a warning, since losing the drive would lose
  both). The file is encrypted under a new **recovery code** of 25 letters and digits, shown once in
  five groups. Write it down with the backup's date, or **Copy** it into a password manager (the
  clipboard is cleared after 60 seconds). Don't keep the code in a file next to the backup. Each backup
  has its own code; nothing is ever overwritten (a second backup on the same day ends in `-2`).
- **Restore...** reads a backup with its recovery code and adds its logins to the drive. For a login
  saved in both (same site and username) the newer password is kept; nothing on the drive is deleted.
  A summary lists what was added and updated. Case, spaces and dashes in the code don't matter, and a
  typo is caught before anything is opened.
- **Import...** reads the file your browser's *Export passwords* writes (Chrome, Edge, Brave or
  Firefox), adds its `https://` logins once and skips the rest (`http://`, apps, empty or already
  saved). PlugPass never deletes, moves or copies that file. It tells you **Delete** the file **now: it
  holds your passwords in plain text.** Do that yourself right after the import.

If the PC locks or the drive is pulled while the recovery code is on screen, the window closes and
the code is gone: delete that backup file and make a new one. A `PlugPass-backup-<date>-<letters>.tmp`
file in the folder (PlugPass was stopped mid-backup) holds nothing usable and can be deleted.

A backup holds only website logins. On a new drive, set up the Google key and Windows sign-in again.

## 7. Windows sign-in

For a local Windows account, on a drive formatted as FAT32 or exFAT.

1. Start menu → **PlugPass** → pick the drive → **Windows sign-in...** and approve the Windows prompt
   (administrator rights: the sign-in tile lives in `Program Files`).
2. Type your Windows password and click **Turn on**.

From then on, with the drive plugged in, Windows signs you in and unlocks without typing. Without it,
your password works as always: PlugPass never hides Windows' own sign-in options.

### Several PCs

One drive can sign you in to up to 8 of your PCs. On each one, install PlugPass 1.2.0 or
newer, plug in the drive and turn Windows sign-in on with that PC's own password. Don't set the drive up
again. The window lists the PCs the drive signs in to, with this one marked "(this PC)".

- **Turn off** stops it on this PC only. **Remove...** takes another PC off the drive, for example one you
  no longer have.
- A PC still on PlugPass 1.1.1 keeps signing in with a drive it already uses. Don't turn Windows sign-in on
  or off there with a drive you share: 1.1.1 can delete another PC's key. Update PlugPass there first.
- The names of your PCs can be read by anyone who has the drive. Your Windows user names and passwords are
  not on it.

### Good to know

- Anyone holding the drive can sign in as you to every PC in the list, so keep it safe.
- Connecting to the PC with Remote Desktop? You can leave the drive plugged in: it signs nobody in while
  the remote connection is in use. Back at the PC, use your password, or pull the drive and plug it in again. A drive left in
  can still sign in later, for example after the PC sleeps, so take it with you if the PC must stay locked.
- Changed your Windows password? The window says Windows rejected the saved password: type the new one
  and click **Update**.
- Lost a drive? Click **Turn off for all drives** on each PC it signs in to. It works without any drive.
- The window says the list of PCs is damaged? Turn Windows sign-in on again on each PC. If someone may have
  an old copy of the drive, click **Turn off for all drives** first.
- If the sign-in screen ever misbehaves, follow
  [If the PlugPass sign-in tile ever gets in the way](windows-signin-recovery.md). Print it or keep it
  on your phone.

## 8. If something goes wrong

- The browser doesn't ask PlugPass: check that the extension is loaded and turned on
  (`brave://extensions`), and that PlugPass is installed (Start menu → **PlugPass** doesn't offer
  **Install**). After an upgrade, *Reload* the extension.
- Forgot the PIN: PlugPass can't recover it. After 8 wrong PINs the key is erased: set the drive up
  again with **Set up drive**, add it to Google again and turn Windows sign-in on again. Your saved
  logins open with the passphrase, and PlugPass offers to link them to the new key.
- Forgot the passphrase: on the PC that set up the drive, your PIN still opens the saved logins;
  make a fresh backup now. If the PIN is gone too, only a backup and its recovery code can bring the
  logins back.
- Lost the drive: sign in with your passwords. Remove the key in your Google account (*Passkeys
  and security keys*), click **Turn off for all drives** (Windows sign-in) on each PC it signs in to, and restore a backup onto a
  new drive.

## 9. Uninstall

1. If you turned on Windows sign-in: Start menu → **PlugPass** → **Windows sign-in...** → **Turn off
   for all drives** (this removes the sign-in tile; it needs administrator rights).
2. Windows *Settings* → *Apps* → *PlugPass* → *Uninstall*.
3. Remove the extension in `brave://extensions` (or `chrome://extensions`, `edge://extensions`).

Uninstalling keeps this PC's half of each drive key in `%LOCALAPPDATA%\PlugPass`, so after a reinstall
your drive works again as before. Your saved logins are on the drive and stay there.
