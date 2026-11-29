# Phase 9 plan: backup, restore and import

Status: tasks 1-4 and checkpoint A done 2026-11-29 (security review and UI pass, fixes below); next:
task 5, the owner's test ([phase9-manual-test.md](phase9-manual-test.md)).
Spec: [spec.md](spec.md) section 3 ("Import", "Backup"), phase 9. Intent:
[intent/password-manager.md](intent/password-manager.md) ("Backup"). Builds on phase 7 (the vault on the drive,
the Saved logins window) and phase 8 (save after login), which stay as they are.

## What this phase delivers

In the **Saved logins** window, three new buttons:

- **Back up...:** writes `PlugPass-backup-<date>.ppbackup` to a folder you choose (a second drive, a
  cloud folder). The file holds the saved logins, encrypted under a **recovery code** that PlugPass
  makes and shows once (25 characters in five groups, like `7QK2M-9XDA4-...`), for you to write
  down.
- **Restore...:** reads a `.ppbackup` with its recovery code and merges it into the drive's logins:
  logins that aren't on the drive are added, and for the same site and username the newer one wins.
  Nothing on the drive is deleted. A summary says what was added, updated and kept.
- **Import...:** reads the "Export passwords" CSV from Chrome, Edge or Brave once, adds its `https://`
  logins, skips the rest, shows a summary, and tells you to delete the CSV (PlugPass never deletes
  files itself).

The backup holds only website logins; the Google key and Windows sign-in are set up again as today.
A drive without saved logins gets **Restore...** next to the setup of a new vault (decision 2).

**Riskiest first:** losing logins. A backup that can't be read back, a recovery code that doesn't open
its own file, or a merge that lets an old copy overwrite a newer password are all silent until the day
the backup is needed. Task 1 proves the backup file format against an independent implementation
(Node's crypto in the tests) before any window or merge is built. Stop and report if it doesn't hold.

## Design

**Recovery code.** 24 random characters from Crockford's base32 alphabet (`0-9 A-Z` without
`I L O U`), 120 bits from `RandomNumberGenerator`, plus one check character from the same alphabet
(a weighted sum mod 32 with odd weights: it catches any single wrong character and most swaps of
two neighbours; a typo it misses is then just "wrong code"): 25
characters, shown in five groups of five. Typing is forgiving: case, spaces and dashes are ignored,
`O` reads as `0`, `I`/`L` as `1`. The check character catches a typo before PBKDF2 runs, so a typo
says "That code has a typo" instead of "wrong code". The code is never written to disk, the log or a command line; it
reaches the clipboard only through Copy, cleared after 60 seconds (decision 3, as changed).

**`.ppbackup` format version 1** (all integers little-endian, like `plugpass.ppkey`):

| Field | Size | |
|---|---|---|
| magic `PPBK` | 4 | |
| version | 2 | 1 |
| PBKDF2 iterations | 4 | 600 000 minimum; fewer is refused when reading |
| salt | 16 | random |
| IV | 16 | random |
| ciphertext length | 4 | |
| ciphertext | n | AES-256-CBC (PKCS#7) of UTF-8 JSON (below) |
| HMAC-SHA256 | 32 | over everything before it (encrypt-then-MAC) |

Keys: PBKDF2-SHA256(normalised code, salt, iterations) → 64 bytes: the first 32 encrypt, the last 32
MAC. The MAC is checked (fixed-time) before anything is decrypted. JSON inside:
`{ "format": "plugpass-backup", "version": 1, "created": "<UTC>", "entries": [ { origin, username,
password, created, updated } ] }`, at most `Vault.MaxEntries` entries and 4 MB. Entry ids are not
kept: they are the drive's own, and a restore makes new ones. A reader refuses unknown versions with
"made by a newer PlugPass" (the file is left alone), so the format can grow later.

**Writing a backup:** to a temp file in the chosen folder, read back and checked (MAC and decrypt
with the code), then renamed; an existing file of the same name is never overwritten (`-2`, `-3` ...).
A folder on the same PlugPass drive gets a warning ("a backup on the same drive is lost with it"),
not a refusal.

**Restore (merge)** runs under the key lock with the phase 7 safe write:

- For each backup entry, the drive's entry with the same origin and username (exact, as in phase 8):
  none → added; the backup's `updated` is newer → its password replaces the drive's (the drive's
  `.bak` keeps the previous file); otherwise the drive's is kept. Equal passwords count as "same".
- Entries that are invalid (not https, too long, empty) are skipped and counted; nothing in the file
  can add more than `Vault.MaxEntries` logins in all.
- The summary: "Added 12, updated 3, already up to date 40, skipped 1." Nothing is written when there
  is nothing to add or update.

**Import (Chrome/Edge/Brave CSV):**

- Header row decides the columns: `name,url,username,password` with an optional `note` (Chrome,
  Brave, newer Edge); columns found by name, so order doesn't matter. Other headers (Firefox, other
  password managers): "This isn't a Chrome, Edge or Brave passwords file", nothing imported.
- RFC 4180 parsing: quoted fields, `""`, commas and line breaks inside quotes, a UTF-8 BOM, CRLF or LF.
  At most 10 MB and `Vault.MaxEntries` rows.
- The url becomes the origin the same way the Saved logins window's site box does (`https://host[:port]`,
  path dropped). `http://`, `android://` and malformed urls are skipped and counted. Empty passwords are
  skipped.
- Same origin and username already on the drive (or earlier in the file): skipped and counted, never
  overwritten (decision 4).
- The CSV is opened read-only and read once into memory; its bytes are cleared after the import (the
  decoded .NET strings can't be wiped and stay until the garbage collector reclaims them). PlugPass never deletes, moves or copies it, and says: "Delete <file name> now: it
  holds your passwords in plain text."

**Windows** (helper's own, like phase 7): a backup window (folder, then the recovery code shown once
with "I've written it down"), a restore window (file, code box, then the summary), an import window
(file, then the summary). All run with the vault unlocked in the Saved logins window, so no new PIN
or passphrase path.

**Test hooks** (test build only, `#if TESTHOOKS`): `vault-backup <root> <folder>`,
`vault-restore <root> <file>`, `vault-import-csv <root> <file>` commands that take the PIN and the
recovery code on stdin (as `vault-add` does) and print the summary; the backup command prints the new
code on stdout for the test (fake data only). The real build has none of these commands
(`tests/passphrase.test.js` style check).

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: the backup file and the recovery code (the risky one)
`host/src/Backup.cs` (new): make and normalise codes (with the check character), write and read
`.ppbackup` v1. No window yet.
- Accept (as `tests/vault.test.js`, fake drives only):
  - a backup made by the helper is decrypted by Node's `crypto` from the spec above, and a file made
    by Node is read by the helper (both directions, so the format is what this plan says);
  - the right code opens it in any spelling (lower case, spaces, `O`/`0`, `I`/`1`); a code with one
    wrong character is caught by the check character; a wrong but valid code is "wrong code";
  - a flipped bit anywhere, a cut-off file, fewer than 600 000 iterations, an unknown version or
    over-limit sizes are refused without decrypting, and the file is never changed;
  - the code has 120 random bits (a thousand codes are all different and use the whole alphabet);
  - the code and the passwords never appear in stderr, logs or files other than the backup.
- Files: `host/src/Backup.cs`, `host/src/Program.cs` (test commands), `tests/backup.test.js`. Size: M.

### Task 2: back up and restore a drive
Writing a backup next to the drive (temp, read back, rename, no overwrite), restore with the merge,
restore onto a drive without a vault (decision 2).
- Accept: back up a drive, restore onto a fresh drive → the same logins fill; restore onto a drive
  that has newer passwords → the newer ones stay; older ones are updated; the summary counts are right;
  restoring twice changes nothing the second time (vault file byte-for-byte unchanged); a backup made
  on another PC restores here; a restore cut off by a pulled drive leaves the old logins (phase 7's
  cut-write hook).
- Files: `host/src/Backup.cs`, `host/src/Vault.cs` (a `Merge` under the key lock), `tests/backup.test.js`.
  Size: M.

### Task 3: import the browser's passwords CSV
`host/src/CsvImport.cs` (new): parse, map to origins, add.
- Accept: real-shaped sample files (Chrome, Edge without `note`, Brave, quoted commas and line breaks,
  BOM, CRLF) import the right logins; `http://`, `android://`, empty passwords, duplicates and junk
  rows are skipped and counted; a Firefox CSV or a random file imports nothing; the CSV file is
  byte-for-byte unchanged and still there afterwards; no password reaches stderr or a log.
- Files: `host/src/CsvImport.cs`, `host/src/Program.cs`, `tests/fixtures/csv/*.csv` (fake logins),
  `tests/csv-import.test.js`. Size: M.

### Task 4: the windows
Back up..., Restore..., Import... in the Saved logins window, the recovery code window, the summaries.
- Accept: the buttons drive the same code as the tests above (`SavedLoginsForm` calls `Backup` and
  `CsvImport`, no second copy of the logic); UI pass with the winforms-ui-designer agent (harness in
  `tools/ui-harness/`, fake data).
- Files: `host/src/SavedLoginsForm.cs`, `host/src/BackupForms.cs` (new), `tools/ui-harness/backup.ps1`.
  Size: M.

### Checkpoint A: ready for the owner's test
Lint, build, all tests; security review (security-auditor agent) of the format, the code, restore and
import; UI pass; fix all must-fix items with tests. Then README ("Saved logins": backup, restore,
import) and `docs/phase9-manual-test.md`.

### Task 5: owner's real test (you, with my steps)
Back up your real drive to a folder of your choice, restore it onto a spare USB drive (or a fresh test
folder) and fill GitHub from it; import a CSV exported from Brave (with a test login added in Brave
first, so no real passwords need exporting if you prefer). I check results read-only.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| A backup that can't be read back when needed | High | Read back and checked before it is kept; format proven both ways against Node; unknown versions refused, never "repaired" |
| An old backup overwrites a newer password | High | Newest `updated` wins; nothing deleted; the drive's `.bak` keeps the previous file; tests for each case |
| The recovery code is lost or mistyped | Med | Shown once with "I've written it down"; check character catches typos; Crockford alphabet avoids look-alikes |
| A stolen backup file is guessed offline | Med | 120-bit random code + PBKDF2 600k: far beyond guessing (unlike a chosen password) |
| The plain-text CSV is left behind | Med | PlugPass says to delete it, by name; it never copies it; buffers cleared |
| A crafted CSV or backup file crashes or bloats the helper | Low | Size and row limits before parsing; MAC checked before decrypting; parser fuzz-style tests on junk |
| Clocks differ between PCs, so "newer" is wrong | Low | Timestamps are UTC; a backup time more than 5 minutes in the future never wins; the summary lists updated logins so a surprise is visible; `.bak` keeps the old file |

## Checkpoint A review (2026-11-29)

Security review (security-auditor agent), all fixed with tests unless noted:
- **Must-fix:** a backup entry dated in the future (a PC clock ahead) beat the drive's newer password.
  Now an incoming time more than 5 minutes ahead never wins, and an added login gets "now".
- Backup and import no longer hold the key lock during key derivation, folder I/O or CSV parsing
  (only the vault read and the merge do), so Google sign-in never waits on a slow cloud folder.
- A merge whose save fails puts the logins back as they are on the drive (nothing unsaved on screen).
- The backup's JSON limit equals the vault's (8 MB), so any vault can be backed up; "too large"
  is reported as such, not as a locked vault.
- CSV records with more than 64 fields are refused before they are built; the restore window
  catches odd paths.
- Not changed: PBKDF2 derives 64 bytes (two 600k chains, as specified); harmless with a 120-bit code.
  The restore summary lists updated logins, not added ones.

## Decisions for the owner

1. **Recovery code per backup:** *Recommended:* a new code for each backup file (write the date next
   to it); nothing new is stored on the drive. *Or:* one code for all backups, kept (encrypted) inside
   the vault so later backups don't show a new one: the vault file format changes to version 2
   (version 1 stays readable), and anyone who unlocks the vault can make backups you can open with
   the same code.
2. **A drive without saved logins:** *Recommended:* **Restore...** is offered when setting up saved
   logins on a drive, so a new drive starts from the backup (you still choose a new vault passphrase).
   *Or:* set up an empty vault first, then restore into it (simpler, one more step for you).
3. **Copy button for the recovery code:** *Recommended:* none: write it on paper (the clipboard is
   readable by other programs, and a pasted code tends to end up in a file next to the backup). *Or:*
   Copy, cleared after 60 seconds, as the vault passphrase has.
4. **Import, same site and username already saved:** *Recommended:* keep the drive's, count it as
   skipped (the browser's copy may be older, and the CSV has no dates). *Or:* replace the drive's
   password with the CSV's.

**Decided 2026-11-29** (all as recommended):
1. A new recovery code for each backup file; nothing new is stored on the drive (vault stays version 1).
2. Restore is offered when setting up saved logins on a drive (`CreateVaultForm`), so a new drive
   starts from the backup with a new vault passphrase. Adds to task 2 (the code) and task 4 (the
   window).
3. No Copy button for the recovery code. **Changed by the owner 2026-11-29** (during the manual test):
   Copy, cleared after 60 seconds and kept out of clipboard history and cloud sync, as the vault
   passphrase has (`ClipboardGuard`).
4. CSV import keeps the drive's login when the same site and username are already saved.
