# Phase 7 plan: the vault on the drive

Status: built and reviewed (owner's OK 2026-11-28). Done: tasks 1-7 and checkpoints A and B ([phase7-manual-test.md](phase7-manual-test.md) passed 2026-11-29, step 5 skipped); next: merge to main on the owner's OK.
Spec: [spec.md](spec.md) section 3 ("Vault on the drive", "Managing logins"), phase 7. Builds on
phase 6 ([phase6-plan.md](phase6-plan.md)), whose fill, account list, session and lock handling stay
as they are; only where the logins come from changes.

## What this phase delivers

Saved logins move from the temporary file on this PC (`spike-logins.bin`) to an encrypted vault on the
drive, `PlugPass\plugpass.ppvault`:

- **This PC (the one that set up the drive):** the PIN opens it, as in phase 6.
- **Any other PC with PlugPass installed:** a passphrase (12+ characters) opens it.
- A "Saved logins" window in the helper app to add, edit, delete and look up logins.
- `plugpass.ppkey` doesn't change: drives set up before phase 7 keep working, and a drive without a
  vault simply has no saved logins.

**Riskiest first:** the file format and its crypto (a mistake here loses or leaks every password) and
writing safely to a drive that can be pulled at any moment. Tasks 1-3 prove those before any window
is built. Stop and report if either doesn't hold up.

## Design

**File** `plugpass.ppvault`, format version 1 (little-endian), encrypt-then-MAC like `plugpass.ppkey`:

| Offset | Field |
|---|---|
| 0 | `"PPVAULT1"` magic (8) |
| 8 | format version = 1 (1), reserved (3) |
| 12 | key ID of the drive's `plugpass.ppkey` (16): which master secret wrap B belongs to |
| 28 | passphrase PBKDF2 iterations (4), salt (16) |
| 48 | wrap A: V wrapped under the passphrase (IV 16 + AES-256-CBC of V 48 + HMAC 32) |
| 144 | wrap B: V wrapped under the master secret (same layout; all zero = none) |
| 240 | IV (16), then AES-256-CBC of the JSON entries under V, then HMAC-SHA256 (32) over everything before it |

- **V** is a random 32-byte vault key. Entries are encrypted under keys derived from it
  (`encKey`/`macKey` = HMAC-SHA256(V, label)), so V itself is never used directly.
- **Wrap A** uses PBKDF2-SHA256(passphrase, salt, 600k minimum), then HMAC labels → AES key + MAC key.
- **Wrap B** uses HMAC-SHA256(master, "PlugPass vault wrap v1"), then the same labels. The master
  secret only comes out of `plugpass.ppkey` with the PIN on this PC, so wrap B is useless elsewhere.
- **Entries** are JSON: `{version: 1, vaultId, generation, entries: [{id, origin, username, password,
  created, updated}]}`. Size limits, as for the key file: 1024 characters per field, 5000 entries,
  8 MB file. `generation` goes up with every save (checkpoint A).
- **Changing the passphrase makes a new V** (checkpoint A), so an old copy of the drive plus the old
  passphrase opens nothing saved afterwards. Opened with the PIN, both wraps are made again; opened
  with the passphrase (another PC, or a wiped key), wrap B is cleared and the PIN works again after
  linking.
- **Rollback warning** (checkpoint A): this PC remembers the highest `generation` it saw per vault
  (`<DataDir>\vaults\<vaultId>.seen`, DPAPI) and warns when a vault opens with a lower one (an older
  copy put back). Saving it makes it current. Another PC can't tell.
- **Writing:** write `plugpass.ppvault.tmp`, flush to the device (write-through), read it back and
  verify the MAC, keep the old file as `plugpass.ppvault.bak`, then rename. A save that changes a wrap
  writes the new file to `.bak` first, then renames, and the next open copies the main file to `.bak`
  if their headers differ, so an old wrap never stays beside a new one. Opening checks the main file
  and falls back to `.bak`, then a complete `.tmp` (with a notice), if the main one is damaged or its
  wrap A doesn't open. A save never builds on the backup if the main file was damaged after opening.
- **Locking:** the helper process behind the browser and the Saved logins window can both write. All
  writes take the existing key lock, and every write re-reads the vault first, so neither overwrites
  the other's change.
- **Wrong passphrase:** nothing is wiped. The helper waits longer after each wrong try (1, 2, 4 … 30 s).
- **After 8 wrong PINs wipe the key file,** the vault still opens with the passphrase. Then, on this
  PC, the helper offers to link the new key (new PIN) by rewriting wrap B.

**Unlock in the helper** (replaces the spike store in `LoginSession`):

1. A key file that this PC can open: the PIN window, as today. The master secret opens wrap B.
2. Otherwise (another PC, or a wiped key): the new passphrase window (the helper's own window, never
   the page). The passphrase opens wrap A.
3. The session rules from phase 6 stay: unlocked once per plug-in; forgotten on unplug, lock, sign-out
   or when the browser closes; nothing unlocked written to disk. V is cleared from memory on lock.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.
Correctness of the format is also checked independently: a Node test reads the vault file the C#
helper writes, with Node's own crypto, given the test passphrase and master.

### Task 1: vault format v1 (`host/src/Vault.cs`)
Create, open with V, read and write entries; magic, version and size checks; HMAC verified before
anything is decrypted.
- Accept:
  - round trip;
  - every byte region tampered with fails;
  - an unknown version is refused, with a clear message;
  - truncated or oversized files are refused;
  - a drive with no vault means "no saved logins";
  - the Node cross-check decrypts the entries.
- Files: `host/src/Vault.cs`, `host/src/Program.cs` (test-build `vault-*` commands for the tests),
  `tests/vault.test.js`. Size: M.

### Task 2: the two wraps
Wrap V under the passphrase (A) and under the master secret (B). Changing the passphrase rewrites
only wrap A; linking a new key rewrites only wrap B and the key ID.
- Accept:
  - the PIN opens the vault on "this PC";
  - with a different `PLUGPASS_HOME` (another PC), only the passphrase does;
  - after the key file is wiped, the passphrase still opens it;
  - the Node cross-check unwraps both;
  - the passphrase never appears in the file, the output or the command line.
- Files: `host/src/Vault.cs`, `tests/vault.test.js`. Size: M.

### Task 3: safe writes and damaged vaults
- Accept:
  - a test-build hook cuts a write off at several points (as if the drive were pulled): the vault then
    still opens with either the old or the new entries, never neither;
  - a damaged main file falls back to `.bak` with a notice;
  - both damaged: a clear error, and nothing is overwritten;
  - two writers at once: neither change is lost.
- Files: `host/src/Vault.cs`, `tests/vault.test.js`. Size: M.

### Checkpoint A: format proven
Lint, build, all tests; security review (security-auditor agent) of the format, wraps and writes;
fix all must-fix items with tests.

**Done 2026-11-29.** Review: no must-fix; crypto construction judged sound. All 5 should-fix items and
the nits fixed with tests, using the owner's decisions:
1. V never changed on a passphrase change → a new V each time; wrap B cleared when opened with the
   passphrase (owner: "unlink, offer relink").
2. A cut between the save and the backup re-wrap could undo a passphrase change → wrap changes write
   `.bak` first; Open evens out differing headers.
3. A damaged wrap A or salt in the main file blocked the passphrase → it now tries the backup.
4. No rollback detection → save counter + this PC's record + warning (owner: "counter + warning").
5. FAT/exFAT renames aren't atomic → Open also tries a complete, verified `.tmp`.
Nits: salt and wrap A built before either goes in the header; unpaired surrogates refused (not a
crash); a save refuses when the main file was damaged after opening; the temp file is removed when a
rename fails. Left as is: the read-back may come from Windows' cache (a weaker check than it sounds);
`KeyLock` is `Local\` (one Windows session), which is fine for one user's helper and window.

### Task 4: passphrase rules and suggestion
12+ characters, checked against a list of common passwords (decision 1); "Suggest" makes five random
words with the system's secure random generator.
- Accept: tests for too short, common, repeated characters, and suggestion entropy/format.
- Files: `host/src/Passphrase.cs` (new), a word list and common-password list under `host/data/`,
  `build.ps1` (embed them), `tests/vault.test.js`. Size: S-M.

### Task 5: the helper serves the vault
`LoginSession` reads the vault instead of the spike store. It unlocks with the PIN (wrap B) or the new
passphrase window (wrap A), with the wrong-passphrase back-off, and clears V on lock. The spike store,
`spike-add-login` and the release guard's spike check are removed. The spike file is handled as in
decision 2.
- Accept:
  - all phase 6 session tests pass against the vault;
  - another-PC tests use the passphrase;
  - the back-off timing;
  - nothing unlocked is written to disk;
  - `SpikeLogins.cs` is gone.
- Files: `host/src/LoginSession.cs`, `host/src/PassphraseForm.cs` (new), `host/src/PinForm.cs`,
  `host/src/Program.cs`, remove `host/src/SpikeLogins.cs` and `host/src/SpikeAddLoginForm.cs`,
  `tests/logins.test.js`. Size: M-L (split if it grows).

### Task 6: create the vault and the Saved logins window
The setup window gets a **Saved logins…** button.
- **No vault yet:** create it. You set a passphrase (typed twice, or "Suggest"), and PlugPass shows it
  once to write down.
- **With a vault:** the Saved logins window, unlocked with the PIN or passphrase. List and search by
  site, add, edit, delete (with a confirm), and show a password (hidden until clicked).
- Both windows are designed with the `winforms-ui-designer` agent, using fake data.
- Accept: tests drive the add, edit and delete logic through test-build commands; screenshots at
  normal and large scale.
- Files: `host/src/SetupForm.cs`, `host/src/SavedLoginsForm.cs` (new), `host/src/PassphraseForm.cs`,
  `tests/vault.test.js`. Size: M-L.

### Checkpoint B: ready for the owner's test
Lint, build, all tests; security review of tasks 4-6 (PIN and passphrase handling, native host); UI
pass; `docs/phase7-manual-test.md`.

**Done 2026-11-29.** Tasks 4-6 as planned, with these notes:
- Tests went into `tests/passphrase.test.js`, `tests/logins.test.js` and `tests/saved-logins.test.js`
  (not `vault.test.js`).
- The lists: SecLists' file has 10,001 entries; the EFF list loses `yo-yo` (it has the separator,
  and `yoyo` is already there), so 1,295 words.
- With a vault on the drive, clicking the PlugPass icon on a site with nothing saved asks for the PIN
  first: which sites the vault holds is only known once it is unlocked. A drive without a vault still
  answers "nothing saved" without a PIN window (and the icon only reacts to a real click).
- The unlock logic is shared by the helper and the Saved logins window (`VaultUnlock.cs`); the logic
  behind the windows is in `VaultSetup.cs`, driven by test-build commands.

Security review (security-auditor): no must-fix; all should-fix items and nits fixed with tests:
1. Locking Windows (or pulling the drive) while an edit dialog was open didn't close the Saved logins
   window or clear the vault key → `LockOut` clears it at once and closes open dialogs.
2. Suggest had ~41 bits (four words) → **five words, ~52 bits** (a copied drive is attacked offline).
3. The passphrase copy could stay in Windows clipboard history / cloud clipboard → the copy carries
   the "exclude from history, cloud and monitors" formats; a busy clipboard is retried; cleared on lock.
4. The browser kept using logins changed or deleted in the window → the helper re-reads the vault
   on every list and fill.
Nits: a different vault file swapped in at the same drive letter forgets the unlock; a lock closes an
open PIN or passphrase window; the passphrase window names the drive and says to continue only after
your own click; the relink question names the key and defaults to No; the test build's back-off unit
is at least 1 ms.

UI pass (winforms-ui-designer): passphrase window, create-vault windows and Saved logins windows at
scale 1.0, 1.5 and 2.0; harness scripts in `tools/ui-harness/`.

### Task 7: owner's real test (you, with my steps)
On your real drive and normal browser profile, after reinstalling:
1. Create the vault and set a passphrase.
2. Check the phase 6 test logins (decision 2).
3. Fill on GitHub from the vault.
4. Add, edit and delete a login in the window.
5. Open the vault "on another PC" (decision 3) with the passphrase and fill there.
6. Change the PIN: the vault still opens.
7. Pull the drive while saving.
8. Win+L.

I check results read-only, and the results are recorded in this file.

Results (2026-11-29, owner, real drive, Brave):

| Step | Result |
| --- | --- |
| 1. Install | Passed. First run showed the old pre-phase-7 install (no Saved logins button); updating from the phase 7 build fixed it. |
| 2. Create the vault | Passed. Suggest, Create, the passphrase shown once, Copy (clipboard empty after a minute), 2 phase 6 logins moved. |
| 3. Fill on GitHub | Passed, PIN once, no second PIN window. |
| 4. Add, edit, delete | Passed. |
| 5. Another PC | Skipped (no second PC or account available); covered only by the automated another-PC tests. |
| 6. Change the PIN | Passed: the window and the fill open with the new PIN. |
| 7. Pull while saving | Passed: opened normally (no backup notice) with the old password. |
| 8. Win+L | Passed: the window closed and the fill asked for the PIN again. |

Read-only checks afterwards: `plugpass.ppvault` starts with `PPVAULT1`, and neither it nor the backup holds
the site, usernames or test passwords in readable form; `spike-logins.bin` is gone; nothing new outside the
drive's `PlugPass` folder and `%LOCALAPPDATA%\PlugPass` (only `vaults\<id>.seen` is new there). Found: the
pull in step 7 left `plugpass.ppvault.tmp` (a complete copy of the cut-off save) on the drive, because the
clean-up delete can't reach a pulled drive. Harmless (the next save replaces it; Open uses it only when the
main file and the backup both fail, with the rollback check), but it lingered until then. Fixed: opening a
good main file now deletes a leftover temp file (kept after a fallback, where it may be the last good
copy); test in `tests/vault.test.js`.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| A format or crypto mistake leaks or loses passwords | High | Tasks 1-3 first; Node cross-check; tamper tests; security review at checkpoint A |
| A drive pulled mid-write corrupts the vault | High | Temp + write-through + verify + `.bak`; cut-off tests at several points |
| A weak passphrase on a copied drive is guessed offline | High | 12+ characters, common-password list, suggested random words; PBKDF2 600k |
| Two windows write at once and one change is lost | Med | Key lock around every write; re-read before write; test |
| The passphrase is forgotten and the key file is wiped | Med | Shown once at setup to write down; phase 9 adds the recovery-code backup |
| The vault file grows the drive's attack surface (a planted file) | Med | MAC checked before parsing; size and count limits; iteration cap like the key file |
| An older valid copy is put back on the drive (deleted logins and an old passphrase return) | Med | Save counter + warning on this PC; a new vault key on each passphrase change. Another PC can't tell (accepted) |

## Decisions for the owner

1. **Common-password check:** *Recommended:* bundle a list of the 10,000 most common passwords (a
   few dozen KB; from SecLists, MIT licence) plus the EFF short word list for "Suggest" (CC BY 3.0,
   credited in the README). *Or:* rules only (length 12+, not one repeated character, not the site or
   username), with no bundled lists.
2. **Your phase 6 test logins:** *Recommended:* when the vault is created, move the logins from
   `spike-logins.bin` into it (after you confirm), then delete that file. *Or:* delete the file without
   moving anything (you re-add GitHub by hand).
3. **"Another PC" for your test:** *Recommended:* a second Windows account on this PC. It has its own
   DPAPI keys, so to PlugPass it is a different PC; you install PlugPass there for that account. *Or:*
   a real second PC.
4. **Showing the passphrase at setup:** *Recommended:* shown once on screen to write down, with a
   "Copy" button that clears the clipboard after 60 seconds. *Or:* shown once, no copy button.

**Decided 2026-11-28:**
1. Bundled lists: common passwords (SecLists, MIT) and the EFF short word list (CC BY 3.0, credited).
2. Move the phase 6 logins into the vault after the owner confirms, then delete `spike-logins.bin`.
3. Use a second Windows account on this PC as "another PC".
4. Show the passphrase once, with a Copy button that clears the clipboard after 60 seconds.
