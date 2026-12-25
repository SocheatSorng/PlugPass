# PlugPass spec

Status: draft, 2026-11-24; passwords section added 2026-11-28; site checks (section 4) added
2026-12-09, released in 1.1.0. Intent:
[docs/intent/usb-security-key.md](intent/usb-security-key.md),
[docs/intent/password-manager.md](intent/password-manager.md),
[docs/intent/site-checks.md](intent/site-checks.md).

## Objective

Turn a normal USB flash drive into a security key for:

1. **Google sign-in** in Chrome/Edge: drive + PIN (min 6 characters).
2. **Windows sign-in** for one local account on each of up to 8 PCs: drive only, no typing.
3. **Passwords for any website** in Chrome/Edge/Brave: saved logins on the drive, PIN once per
   plug-in, filled with one click.

The normal password always keeps working for 1 and 2. Nothing PlugPass does may ever block it.

## Parts

| Part | Folder | Language | Does |
|---|---|---|---|
| Helper app | `host/` | C# 5, .NET Framework 4.8 (Windows' own csc) | Security-key logic, drive setup, PIN prompt, Chrome native messaging host |
| Browser extension | `extension/` | JavaScript, Manifest V3 | Answers Google's security-key requests by asking the helper app |
| Sign-in tile | `credprov/` (later) | C++ (COM DLL) | Windows credential provider: signs in when the drive is present |

### 1. Google: software security key

Windows 10 has no way for an app to register itself as a security key with the browser
(Windows 11 passkey-provider plugins don't exist here), and a flash drive can't speak the USB
security-key protocol. So the extension stands in:

- A content script in the page's own world, only on Google's sign-in and account pages, wraps
  `navigator.credentials.create/get`. When Google asks for a security key, it forwards the request
  (via an isolated content script and the service worker) to the helper app over native messaging.
- The helper app acts like a CTAP2 authenticator: it finds the PlugPass drive, asks for the PIN in
  its own window (never in the web page), and creates or signs with an ES256 (P-256) credential.
- **Keys:** the drive holds one random master secret in `PlugPass\plugpass.ppkey`, encrypted under
  the PIN (PBKDF2-SHA256 600k + AES-256-CBC + HMAC-SHA256, like VaultKeep's `PinBox`). Each site
  credential's private key is wrapped by that master secret inside the credential ID, so nothing
  per-site needs to be stored. A signature counter lives on the drive.
- Attestation: `none` (self). The origin and RP ID come from the browser (`sender.origin`), never
  from page-supplied data.
- PIN guessing: 8 wrong PINs in a row wipe the master secret on that drive (like a hardware key);
  the helper warns from attempt 5.

**Risk to test first (phase 1):** Google may reject an assertion that doesn't come from the browser's
real WebAuthn stack, or may want hardware attestation. Phase 1 proves the round trip on webauthn.io,
then on a Google account, before anything else is built.

**Result (2026-11-24, Brave):** webauthn.io register + sign-in work. Google accepted a PlugPass key with
`none` attestation ("New security key added to your account"). Path: Security > Passkeys and security
keys > Create a passkey > (on a PC without Windows Hello Google shows "can't be created on this device")
> **Use another device**: that request is a plain security key (not discoverable, no PIN required),
which phase 1 serves. Google sign-in with it: pending.

### 2. Windows: sign-in tile (credential provider)

- Enrolment (in the helper app, after a Windows password check): asks for the Windows password once,
  creates a random 32-byte key **K** and writes it to the drive. The password is encrypted with K and
  then with machine-scope DPAPI, and stored on the PC in a folder only SYSTEM and Administrators can
  read. The drive alone is useless (the PC has the password blob); the PC alone is useless (the drive has K).
- At the sign-in screen, the tile looks for a drive with a K that decrypts this PC's blob. If found, it
  signs in automatically (auto-logon credential). If not, it shows nothing, and the normal password
  tile works as always.
- While the PC is in use over Remote Desktop the tile shows nothing, on the PC's own screen and in the
  remote session (since 1.2.1): signing in at the PC's screen would take the session back and drop the
  remote connection. After the connection ends, that sign-in screen offers no tile until the drive is
  plugged in again; a new sign-in screen (e.g. after sleep) signs in as with any drive left in.
- If the Windows password changes, sign-in with the stored one fails: the tile steps aside and the
  helper asks to re-enrol at the next sign-in.
- One drive can do this on up to 8 PCs (since 1.2.0). `PlugPass\windows.keys` holds one entry per PC: its
  enrolment ID, its own K and the PC's name. Each PC changes only its own entry, and the owner can take
  another PC off the drive. Format, drives from 1.1.1 (`windows.key`), window and security notes:
  [spec-several-pcs.md](spec-several-pcs.md).
- PlugPass never filters or hides Windows' own providers (no `ICredentialProviderFilter`). Safe Mode
  doesn't load third-party providers, so it is always a way back in.
- Needs a C++ compiler (Visual Studio Build Tools); not installed yet. Decide before phase 4.

### 3. Passwords for any website

**Flow.** Plug in the drive, open a login page, click the PlugPass icon in the username field. The
first time after plug-in the helper app asks for the PIN (on the PC that set up the drive) or the
passphrase (on any other PC) in its own window. One saved account fills at
once; several show a list. After a manual sign-in, PlugPass offers to save (or update) the login.

**Vault on the drive.** A new file `PlugPass\plugpass.ppvault` next to the key file:

- **Works on any PC with PlugPass installed** (decided 2026-11-28). The vault doesn't depend on this
  PC's `pcSecret`, so it needs its own strong secret: a **passphrase**, set when the vault is created,
  minimum 12 characters (PlugPass suggests five random words), checked against a list of common
  passwords.
- The entries are encrypted under a random 32-byte vault key **V**. The header stores V wrapped twice:
  1. under the passphrase: PBKDF2-SHA256 (600k minimum, salt) → AES-256-CBC + HMAC. Opens the vault on
     **any PC**.
  2. under the master secret the PIN already unlocks: HMAC-SHA256(master, label). Lets **this PC** (the
     one that set up the drive) open the vault with the PIN, as agreed.
- Format version 1: header (magic, version, key ID of the drive's key file, both wrapped copies of V,
  salt, iterations, IV), AES-256-CBC of a JSON list of entries, HMAC-SHA256 over header + ciphertext
  (encrypt-then-MAC, like `plugpass.ppkey`).
- **`plugpass.ppkey` does not change**, so existing drives keep working; a drive without a vault file
  has no saved logins. Changing the PIN leaves the vault alone; changing the passphrase rewrites only
  its wrapped copy of V.
- Wrong passphrases don't wipe anything (a copied file can be guessed offline anyway; the passphrase's
  strength is the protection), but the helper waits longer after each wrong try. 8 wrong PINs still
  wipe the key file as today; the vault then still opens with the passphrase.
- **Accepted trade-off:** anyone who copies the drive can try to guess the passphrase offline, on any
  PC, without limit. A 12+ character passphrase with PBKDF2 600k makes that impractical; a weak one
  would not, which is why it's checked.
- Entry: `id`, `origin` (e.g. `https://github.com`), `username`, `password`, `created`, `updated`.
  The vault is rewritten whole (write to a temp file, flush, rename) so a pulled drive never leaves half
  a vault; the previous copy is kept as `plugpass.ppvault.bak` until the new one is verified.

**Unlocked until unplug or lock.** Today each request starts a fresh helper process
(`sendNativeMessage`). Passwords need one long-running helper: the service worker opens a
`chrome.runtime.connectNative` port (which also keeps the worker alive), the helper keeps the vault
keys in memory, and forgets them, closing the port, when the drive is removed, the PC is locked, the
user signs out, or the browser closes. Nothing unlocked is written to disk.

**Extension.** New content script on `https://*/*` in every frame (`all_frames`), isolated world:

- **Frames** (decided 2026-11-28): a login form inside a frame is handled by the content script in
  that frame, and the origin checked is **that frame's** `sender.origin`, not the address bar's.
  Sandboxed or opaque frames (`null` origin) and `about:blank`/`data:` frames get nothing. When the
  frame's site differs from the address bar's, the list says so ("github.com login, inside
  example.com") before you pick. No fill into a frame that is hidden, tiny, transparent or covered
  (checked when the icon is clicked, with IntersectionObserver v2 `isVisible` where available). The
  WebAuthn path stays top-frame only.

- Finds login forms (a visible password field and the text/email field before it) and puts the
  PlugPass icon in the username field. Only `isTrusted` clicks count.
- The account list is drawn in an extension page inside an iframe (`web_accessible_resources`), so the
  page can't read the usernames or fake the list. The page only ever sees the one login you picked,
  when it's filled.
- **The origin comes from `sender.origin`**, never from the page. Exact origin match (scheme, host,
  port); no fill on `http://` pages; no fill into hidden or zero-size fields; never submits the form.
- Save offer: on submit of a form with a password, the content script sends the username and password
  to the service worker, which asks the helper. The helper shows "Save this login?" / "Update the saved
  password?" in its own window, so a page can't click it for you. Nothing is kept if you decline.
- Permissions grow from `nativeMessaging` to `nativeMessaging` + the `https://*/*` content script.
  `tests/extension.test.js` pins the exact list.

**Managing logins.** A "Saved logins" window in the helper app (open from the setup window): list,
search, add, edit, delete, show password (after the PIN). Designed with the `winforms-ui-designer`
agent.

**Import.** Chrome/Edge/Brave "Export passwords" CSV (`name,url,username,password,note`), read once in
the helper app; only `https://` URLs are imported, duplicates skipped, a summary shown. PlugPass tells
you to delete the CSV afterwards; it never deletes files itself.

**Backup.** "Back up logins" writes `PlugPass-backup-<date>.ppbackup` to a folder you choose:
- The vault entries encrypted under a **recovery code** that PlugPass generates and shows once
  (24 random characters, in groups, to write down). PBKDF2-SHA256 600k + AES-256-CBC + HMAC, own
  format version 1.
- Restore onto a drive that's already set up merges the entries (newest wins per origin + username).
- The backup holds only website logins; the Google key and Windows sign-in are set up again as today.

### 4. Site checks for saved logins

Full spec: [spec-site-checks.md](spec-site-checks.md). In short: PlugPass marks saved logins whose
website looks gone, so the owner can tidy them up; it never deletes or changes a login and never
blocks a fill. Off until the owner turns it on in Saved logins: **Check now**, or a weekly check that
runs in the long-running helper only while the logins are unlocked. One DNS lookup and one HTTPS
`HEAD` per public `https` site (no redirects, cookies, credentials or body); local, private and odd-port
sites are never contacted. Gone = no answer on 3 days over at least 14 days, from runs that reached the
internet; any answer clears it. The setting and history live per drive in `plugpass.ppsites` v1
(AES-256-CBC + HMAC-SHA256 under keys derived from the vault key, bound to the vault ID); host names
only, never usernames or passwords.

**Risks to test first (phase 6):** filling real sites (JavaScript frameworks that ignore a plain
`value` change; multi-step logins that ask for the username and password on separate pages), and a
helper that stays alive and reliably notices unplug and lock.

## Phases

0. **Foundation** (done): repo, lint, tests, pre-commit, CI, security workflows, agent, CLAUDE.md.
1. **Spike: does Google accept it?** Extension + helper with a temporary master secret in
   `%LOCALAPPDATA%\PlugPass\spike-master.bin` (DPAPI, no drive, no PIN; `host/src/SpikeMaster.cs`) and a
   consent window instead of the PIN. Register and sign in on webauthn.io, then on Google (owner's
   choice of account). Stop and report if Google refuses. Steps: `docs/phase1-manual-test.md`.
2. **Drive key + PIN:** key file format, PIN box, wrong-PIN counter, drive detection; full tests with a
   folder standing in for the drive (`--key-dir`, test build only).
3. **Google, finished:** setup window (prepare drive, set PIN), native host registration in HKCU,
   extension install steps, PIN dialog (designed with the UI designer agent).
4. **Windows sign-in tile:** enrolment, C++ credential provider, tested in a harness that calls it
   without registering it; registered on the real sign-in screen only with the owner's OK.
5. **Release:** installer/uninstaller, `/security-review`, README for users.

Passwords for any website (section 3), riskiest first:

6. **Spike: fill on real sites.** Content script on `https://*/*`, login-form detection, the icon, the
   account list iframe, and fill. A long-running helper over `connectNative` that serves a **fake
   vault from a test folder (test build only)**, asks for the PIN once and drops it on unplug/lock.
   Proven on a local test page with plain, React-style, two-step and cross-origin-iframe login forms
   (plus a hidden-iframe and a look-alike-origin page that must get nothing), then on one real site
   of the owner's choice in a test browser profile. Stop and report if filling or the long-running
   helper doesn't hold up.
7. **Vault on the drive:** `plugpass.ppvault` format v1, vault key wrapped by passphrase and by the
   master secret, passphrase setup and strength check, unlock on another PC, atomic writes,
   damaged-vault handling, "Saved logins" window (add, edit, delete). Full tests with `--key-dir`,
   including a pulled-drive-mid-write case and an old drive with no vault file.
8. **Save after login:** submit detection, "Save / Update this login?" in the helper's own window,
   several accounts per site. Tests for the origin checks and that nothing is kept on decline.
9. **Backup, restore and import:** recovery code, `.ppbackup` format v1, restore/merge onto a new
   drive, Chrome CSV import.
10. **Release passwords:** `/security-review` (security-auditor agent), UI pass, README and user guide,
    extension and helper version bump, release zip.
11. **Site checks** (section 4, [phase11-plan.md](phase11-plan.md)): probe and rules, encrypted check
    file, weekly run in the helper, Saved logins window, owner's real check; released as 1.1.0.
12. **One drive, several PCs** ([spec-several-pcs.md](spec-several-pcs.md),
    [phase12-plan.md](phase12-plan.md)): a list of PC keys on the drive, the tile that reads it, drives
    from 1.1.1, the PC list in the Windows sign-in window, owner's real test on two PCs; released as 1.2.0.

## Success criteria

- The drive is added as a security key in Google account settings, and signing in to Google with it works.
- Restarting the PC with the drive in reaches the desktop without typing. Without it, the password works.
- A copied drive does nothing on another PC, and a copied key file needs the PIN for Google.
- Passwords: a login saved on a test site and on one of the owner's sites fills with one click; after
  unplug and replug one PIN unlocks again; two accounts on one site both offered; a login for one site
  is never offered on another (including look-alike and `http://` origins); a backup restores onto a
  fresh drive; a drive set up before the vault existed keeps working unchanged.
- Lint, build and all tests pass on every change; CI is green.

## Open questions (passwords)

1. ~~This PC only, or any PC?~~ Decided 2026-11-28: any PC, with a passphrase (see "Vault on the
   drive"); the PIN still works on the PC that set up the drive.
2. ~~Where the account list appears~~ Decided 2026-11-28: in the page, in an extension-owned iframe
   under the username field.
3. ~~Sites that log in inside an iframe~~ Decided 2026-11-28: frames are supported from phase 6, with
   the frame's own origin and the visibility checks above.

## Boundaries

- **Always:** password fallback; tests use fake drives (`--key-dir`) and `PLUGPASS_HOME` under `tests/out/`.
- **Ask first:** registering the native host, loading the extension, registering the sign-in tile,
  touching the owner's real Google account, installing build tools, widening the extension's
  permissions beyond `https://*/*`, using the owner's real sites or saved passwords.
- **Never:** store or log the Windows password, PIN, master secret, saved passwords or the recovery code
  in plain text; put secrets on a command line or in a URL; weaken crypto parameters; ship the test
  build; fill without a trusted click or on a different origin; submit a form for the user.
