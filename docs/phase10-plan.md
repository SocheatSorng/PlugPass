# Phase 10 plan: release passwords

Status: tasks 1-4 and checkpoint A done 2026-11-29 (security review: the must-fix and all four
should-fixes fixed with tests; the owner chose the 8-digit rule for all-digit PINs and
dropping webauthn.io from the release). Task 5, the owner's test, passed 2026-11-30
(`docs/phase10-manual-test.md#results`). Task 6 done 2026-11-30: main pushed, CI, Security and
CodeQL green, tag v1.0.0 released by release.yml (zip + SHA-256, checked after download). Phase 10 is done.
Spec: [spec.md](spec.md) phase 10 ("Release passwords") and "Success criteria". Builds on phases 6-9
(fill, the vault, save after login, backup/restore/import), which are done and merged; this phase adds
no new feature. It makes what is there safe to hand to someone else: one review of the whole password
path, an upgrade that keeps existing drives and installs working, a user guide, version 1.0.0 and a
release zip.

## What this phase delivers

- **A release:** `PlugPass-1.0.0.zip` (the real `PlugPass.exe`, the sign-in tile DLL, the extension),
  built the same way locally and on GitHub (decision 2).
- **Safe upgrade from 0.3.0:** installing over the installed copy (while the browser has the helper
  running) works; drives set up before saved logins existed, vaults, backups and the Windows sign-in
  keep working unchanged; the extension's new content scripts are picked up after a reload, and the
  guide says how.
- **A user guide** (`docs/user-guide.md`, decision 3) and an up-to-date README: what PlugPass does today
  (Google, Windows sign-in, saved logins), install, upgrade, everyday use, backup, recovery, uninstall.
- **One security review of the whole password path** end to end (extension → service worker → native
  host → vault → backup), not phase by phase, plus `/security-review` of the release diff.
- **Clean-up of the spikes** (decision 4): the phase 6 import code and the phase 1 test secret.

**Riskiest first:** the upgrade. Everything was tested on fresh installs and fresh drives; the owner's
own PC has 0.3.0 installed, a running helper, a drive with a vault, and a Windows sign-in tile. An
upgrade that fails half-way (the exe in use, the tile DLL locked by LogonUI, a stale extension) or
that misreads an older drive is the one way this release can lock someone out of their logins. Task 1
proves the upgrade in a harness before anything else changes. Stop and report if it doesn't hold.

## Design

**Upgrade (installer, `host/src/Installer.cs`):**

- Installing over an existing copy replaces `PlugPass.exe` and `extension\` in
  `%LOCALAPPDATA%\Programs\PlugPass`. A running helper (the browser's native host) keeps the old exe
  locked: the installer renames the old exe aside (`PlugPass.exe.old`, allowed while it runs), puts the
  new one in, and deletes `.old` at the next start. It never kills the browser's helper.
- The sign-in tile (HKLM, `Program Files`) is not touched by a per-user install. If the installed
  tile's version differs, the setup window says so and offers the existing elevated `install-tile`
  (task 1 checks how it behaves when LogonUI has the DLL loaded); nothing is changed without the
  owner's click.
- Data formats don't change in this phase: key file v1, vault v1, backup v1, enrolment as today. The
  tests prove 1.0.0 reads what 0.3.0 and the phase 7-9 builds wrote (fixtures made with the old builds,
  fake data only).
- After an upgrade the extension needs **Reload** in `brave://extensions` (an unpacked extension isn't
  updated by the browser). The extension tells the helper its version on connect; when they differ,
  the helper's PIN window shows one line: "Reload the PlugPass extension in your browser's extensions
  page." Nothing else changes in the extension.

**Version 1.0.0** in `package.json`, `extension/manifest.json` and `Program.Version` (the existing
tests check that they match). A `CHANGELOG.md` with 0.3.0 and 1.0.0.

**Release zip:** `build.ps1` already writes `dist\PlugPass-<version>.zip` from the real build only
(never `bin\test`). A test opens the zip and checks: the file list is exactly `PlugPass.exe`,
`PlugPassCredProv.dll`, `extension/**`; no TESTHOOKS strings (`PLUGPASS_HOME`, `vault-backup`,
`--key-dir`) in the exe; the manifest version matches. With decision 2, a `release.yml` workflow does
the same on a `v*` tag and attaches the zip and its SHA-256 to a GitHub Release (actions pinned to full
SHAs, `permissions: contents: write` only on that job, `step-security/harden-runner` first).

**Docs-drift test** (`tests/docs.test.js`, the standing rule for every project, missing here so far):
commands, file names, buttons and quoted messages in README and `docs/user-guide.md` must exist in the
code (for example "Back up...", "Restore a backup...", the CSV delete notice, `PlugPass-backup-`), and
every relative link must resolve.

**Review scope (checkpoint A):** the security-auditor agent reads the whole password path with this
threat model: a malicious web page (fake forms, frames, look-alike origins, scripted clicks), another
program on the PC (other native-messaging clients, the clipboard, files in `%LOCALAPPDATA%`), a stolen
or copied drive, a stolen backup file, a crafted CSV or backup. Then `/security-review` of the release
diff. Must-fix items are fixed with tests before the owner's test.

**UI pass:** the winforms-ui-designer agent goes over every window together once (PIN, setup, Saved
logins, save offer, passphrase, backup, restore, Windows sign-in) for one consistent look: the same
margins, button order and widths, and colour use (red only for errors: the phase 9 same-drive notice
becomes a plain warning, decision 5). Harnesses in `tools/ui-harness/`, fake data only.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: the upgrade (the risky one)
- Accept (test build, `PLUGPASS_HOME` install folder, fake drives only):
  - install the 0.3.0 build, start it as a long-running helper (holding the exe), install 1.0.0 over
    it: the new exe is in place, `version` prints 1.0.0, the old helper keeps running until it exits,
    `.old` is gone after the next start, the uninstall entry shows 1.0.0;
  - drives, vaults, backups and enrolments written by the 0.3.0 and phase 7-9 builds open unchanged
    with 1.0.0 (fixtures generated once from those commits, fake data, committed under
    `tests/fixtures/upgrade/`);
  - a version mismatch between extension and helper gives the reload line; matching versions don't;
  - the tile is never touched by a per-user install.
- Files: `host/src/Installer.cs`, `host/src/NativeHost.cs`, `extension/src/*`, `tests/upgrade.test.js`,
  `tests/fixtures/upgrade/`. Size: M.

### Task 2: clean-up (decision 4)
Remove `SpikeImport.cs` and its "move the phase 6 test logins" path and `vault-import-spike`; the
helper deletes a leftover `spike-master.bin` / `spike-logins.bin` only after the owner agreed (decision
4). Tests that the real build has none of the spike code paths.
- Files: `host/src/SpikeImport.cs` (removed), `host/src/VaultSetup.cs`, `host/src/SetupForm.cs`,
  `host/src/Program.cs`, tests. Size: S.

### Task 3: version, zip, release workflow
Version 1.0.0, `CHANGELOG.md`, the zip test, `release.yml` (decision 2).
- Files: `package.json`, `extension/manifest.json`, `host/src/Program.cs`, `CHANGELOG.md`,
  `tests/release.test.js`, `.github/workflows/release.yml`. Size: S.

### Task 4: user guide, README, docs-drift test
`docs/user-guide.md` (decision 3), README status and install/upgrade sections brought up to date,
`tests/docs.test.js`.
- Files: `README.md`, `docs/user-guide.md`, `tests/docs.test.js`. Size: M.

### Checkpoint A: ready for the owner's test
Security review of the whole password path (security-auditor agent) and `/security-review`; UI pass
over all windows (decision 5); fix all must-fix items with tests. Lint, build, all tests. Then
`docs/phase10-manual-test.md`.

### Task 5: owner's real test (you, with my steps)
On your PC: upgrade the installed 0.3.0 to 1.0.0 from the zip while Brave is open; reload the
extension; check Google sign-in, Windows sign-in, filling and saving a login, and a backup with the
new version. I check results read-only.

### Task 6: publish (only with your OK)
Before pushing to GitHub (38+ commits not pushed yet): check the files and the whole history for
personal details, confirm the repository's visibility, push with your noreply address, make every
workflow green by fixing causes, then tag `v1.0.0` (decision 2). Nothing is pushed or tagged without
your yes at that moment.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| An upgrade fails half-way and the helper won't start | High | Rename-aside instead of overwrite; tested with the old exe running; uninstall/reinstall path documented; the password always works |
| 1.0.0 misreads a drive or vault an older build wrote | High | No format changes; fixtures from the old builds opened in tests; unknown versions refused, never "repaired" |
| A stale extension talks to a new helper | Med | Version line in the PIN window; the guide's upgrade steps say to reload |
| The test build or test commands reach the zip | High | The zip test checks the file list and that no test-only strings are in the exe |
| Personal details in the pushed history | Med | Task 6 checks files and history first; noreply address; nothing pushed without the owner's OK |
| An unsigned exe triggers SmartScreen for other users | Low | Documented in the guide ("More info → Run anyway"), with the zip's SHA-256 to compare; code signing is out of scope |
| The guide drifts from the app | Low | `tests/docs.test.js` checks buttons, messages, commands and links |

## Decisions for the owner

1. **Version number:** *Recommended:* **0.4.0** (saved logins are new; still before 1.0 while only you
   use it). *Or:* **1.0.0** (call it finished for others to use).
2. **Where the release goes:** *Recommended:* a GitHub Release made by a `release.yml` workflow on a
   `v1.0.0` tag (built on GitHub's Windows runner, zip + SHA-256 attached; your push and tag are the
   only manual steps). *Or:* build the zip locally and upload it to a GitHub Release yourself. *Or:* no
   GitHub Release; the zip stays local.
3. **User guide:** *Recommended:* a separate `docs/user-guide.md` (step by step, for someone who isn't
   you), with the README kept short and linking to it. *Or:* everything in the README.
4. **Spike leftovers:** your PC still has `%LOCALAPPDATA%\PlugPass\spike-master.bin` (the phase 1 test
   secret; I only looked at the name), and the helper still has the phase 6 "move test logins" code.
   *Recommended:* remove the code, and you delete `spike-master.bin` yourself after removing the phase 1
   test passkey from your Google account (Security → Passkeys and security keys), if it is still listed.
   *Or:* PlugPass deletes the spike files itself on first start (after asking).
5. **Polish from the phase 9 review:** *Recommended:* include both small items: the same-drive notice
   in the backup window as a plain warning instead of error red, and the restore summary also listing
   added logins (as it lists updated ones). *Or:* leave them.

**Decided 2026-11-29:**
1. **1.0.0** (not the recommended 0.4.0): this release is meant for other people to use.
2. A GitHub Release made by `release.yml` on a `v1.0.0` tag (zip + SHA-256 attached).
3. A separate `docs/user-guide.md`; the README stays short and links to it.
4. The spike code is removed; the owner deletes `spike-master.bin` by hand after removing the phase 1
   test passkey from Google if it is still listed. PlugPass deletes no spike files.
5. Both phase 9 polish items are included (plain warning colour; added logins listed after a restore).
