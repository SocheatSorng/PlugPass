# Phase 12 plan: one drive, several PCs

Status: approved 2026-12-25 (both decisions as recommended). Tasks 1 to 4 and checkpoint A done 2026-12-25.
Spec: [spec-several-pcs.md](spec-several-pcs.md). Intent: [intent/several-pcs.md](intent/several-pcs.md).
Builds on phase 4 (sign-in tile, `WindowsKey`). Tasks are tracked in PhaseBoard (PPASS).

## What this phase delivers

One USB drive that signs in to Windows on up to 8 PCs, and a Windows sign-in window that lists them by
name. Released as 1.2.0. The browser extension, Google key and saved logins don't change.

**Riskiest first:** the C++ tile runs as SYSTEM on the sign-in screen and will read a longer,
variable-length file from an untrusted drive. Task 1 proves the parser and the "two PCs, one drive" idea
in the harness before any window is built. Stop and report if it doesn't hold up.

## Design

- **`WindowsKeyList`** (`host/src/WindowsKeyList.cs`, new): reads and writes `windows.keys`. Results:
  missing, damaged, newer version, or a list of entries. It holds no registry code.
- **`WindowsKey`** keeps the registry half and the password encryption, and works on this PC's entry: the
  one whose ID has a value in the sign-in key. A stale ID from another PC is never touched.
- **Order when turning on:** new PC half in the registry → new list on the drive → `windows.key` deleted if
  it was this PC's → old PC half deleted. A drive pulled at any step leaves the old or the new
  sign-in working, or the password.
- **Tile** (`credprov/src/winkey.cpp`): one 657-byte stack buffer, exact length check, loop over the
  entries, wipe. `ProbeDrive` returns a key only after it decrypts.
- **Tile updates:** "Turn on" and "Update" already install the matching tile first, so the new list is
  never written for a tile that can't read it.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: the list format and the tile that reads it (the risky one)
`WindowsKeyList`, the new reader in the tile, and `Enrol` writing this PC's entry.
- Accept:
  - Two registry keys and one drive folder: the harness signs in for both "PCs", and for neither with a
    third registry key.
  - A file built by Node from the spec works in the tile, and Node reads what the helper wrote.
  - Hostile files (every length from 0 to 657, count 9 and 255, count not matching the length, newer
    version, random bytes) give no tile and no crash. A bad entry before a good one doesn't hide it.
- Verify: `tests/windows-key-list.test.js`, `tests/credprov.test.js`.
- Files: `host/src/WindowsKeyList.cs`, `host/src/WindowsKey.cs`, `credprov/src/winkey.cpp`,
  `tests/windows-key-list.test.js`, `tests/credprov.test.js`. Size: M. Depends on: none.

**As built:** the hostile files go through a new `credprov-harness.exe probe <folder>` mode (the tile's own
reader, hundreds of folders in one process), because the full sign-in conversation waits 5 seconds each
time it finds nothing. The refusals for a 9th PC and for a damaged or newer list came with this task.

### Task 2: drives from 1.1.1
Reading `windows.key`, moving it on "Update", and leaving another PC's file alone.
- Accept:
  - A v1 drive signs in unchanged. After "Update" the key is in the list and `windows.key` is gone.
  - Turning on PC B leaves PC A's `windows.key` byte-identical, and both sign in.
  - A drive pulled at each step of the move (cut-write hook) still signs in or falls back to the password.
- Verify: `tests/windows-key.test.js`, `tests/credprov.test.js`.
- Files: `host/src/WindowsKey.cs`, `credprov/src/winkey.cpp`, both tests. Size: M. Depends on: 1.

**As built:** also cross-checked by hand with the real 1.1.1 test build: a PC on 1.1.1 and one on this
version share a drive, both sign in, and 1.1.1 turning on again leaves the list alone.

### Task 3: turn off, remove, reject, full, damaged
- Accept:
  - Turn off, a rejected password and "Turn off for all drives" on PC A leave PC B's entry
    byte-identical. Removing PC B from PC A changes nothing in PC A's registry.
  - "ON" needs an entry for this PC (test for the 1.1.1 bug: a drive holding only another PC's key is
    off, and turning off there deletes nothing).
  - 9th PC refused; damaged list replaced only when confirmed; newer version never written; two writers
    at once lose nothing; no user name or password in the drive files.
- Verify: `tests/windows-key.test.js`, `tests/windows-key-list.test.js`.
- Files: `host/src/WindowsKey.cs`, `host/src/WindowsKeyList.cs`, `host/src/Program.cs`, tests. Size: M.
  Depends on: 1, 2.

### Checkpoint A
Lint, build, all tests. Security review (security-auditor agent) of the format, the tile's parser and
the registry handling. Must-fix items fixed, with tests.

**Review (2026-12-25, security-auditor agent, source only):** the tile's parser came out clean, and no way
to sign in without a valid key was found. Fixed, with tests in `tests/windows-key-safety.test.js`:
- **Must fix:** "Turn off for all drives" read the drive and took the lock first, so either could block
  shutting out a lost drive. This PC's halves now go first.
- **Must fix:** deletes on the drive didn't check for links. They are now refused on a drive that can hold
  links, or through a linked `PlugPass` folder.
- **Should fix:** an update that was cut off could leave an old half, so an old copy of the drive still
  signed in after "Turn off" (a `<old id>.replaced` registry value now links the two); an unexpected
  exception from the lock; keys left in temporary files.
- **Nits fixed:** "can't read" never counts as "no list"; keys wiped from memory in more places; the window
  opens when the drive can't be read.
- **Left as is:** a drive carrying a copied enrolment ID with a wrong key counts as this PC's, so "Update"
  or "Turn off" with it turns off the real drive. It needs someone who has read the real drive, and the
  result is only the password.

### Task 4: the Windows sign-in window
The PC list, "(this PC)", "Remove...", the new warning, and the damaged, newer and full messages.
- Accept:
  - The window calls the same code as the tests. Names with control or text-direction characters show
    safely, and "(this PC)" is drawn apart from the name, which a drive could fake.
  - Replacing a damaged list warns that an old copy of the drive may still sign in until "Turn off for all
    drives". A turn-off that fails on the drive says that this PC is off. The window opens with an
    unreadable drive.
  - UI pass with the `winforms-ui-designer` agent on fake data (0, 1, 3 and 8 PCs, an old drive, damaged;
    100% and 150%).
- Files: `host/src/WindowsSignInForm.cs`, `host/src/Program.cs`, `tools/ui-harness/`,
  `tests/windows-signin-window.test.js`. Size: M. Depends on: 3.

**As built:** the tests click the real window's buttons off-screen (`windows-window-test`, test build only).
The questions before removing something have Cancel as the default, and the keyboard never starts on a
"Remove..." button. Not fitted: 8 PCs on a 768-pixel-high screen at 125%, where the list would need to scroll.

### Checkpoint B: ready for the owner's test
Lint, build, all tests; `/security-review` of the branch. User guide sections 7 (several PCs, lost
drive on each PC, PC names readable), README line, `docs/windows-signin-recovery.md` re-read, and
`docs/phase12-manual-test.md`.

**Review (2026-12-25, whole branch, source only):** no exploitable vulnerability found. One bug, fixed with
tests: with the drive pulled out after the window opened, "Turn off" said off but left this PC's half, so the
drive still signed in (1.1.1 has this too). "Turn off" now acts on the enrolments the window showed, and a
missing drive is never taken for one without keys. The version is already 1.2.0, so the owner tests the
build that would be released.

### Task 5: owner's real test (you, with my steps)
Restore point and the recovery page ready on each PC first; you install the tile and type every password.
1. **This PC, before clicking Update:** the current drive still unlocks it.
2. **This PC, Update:** Win+L unlocks with the drive.
3. **Second PC:** install, turn on, Win+L unlocks.
4. **Back on this PC:** still unlocks, and the list shows both names.
5. Without the drive, the password works on both.

I check read-only on this PC. Needs your second PC, with a local Windows account.

**Result (2026-12-25):** the owner reports that every step works on both PCs. Checked read-only on this PC: the
installed app, the admin copy and the tile are the 1.2.0 build, the tile is registered, and the saved sign-in
can't be read without administrator rights. The drive wasn't plugged in, so its new file wasn't looked at.

### Task 6: release 1.2.0
Version, changelog, release zip, spec delta folded into `spec.md` section 2. Merge, push and tag only
when you say so.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| The tile crashes the sign-in screen on a bad file | High | Fixed buffer, exact lengths, hostile-file tests in the harness, security review, recovery page; the password path is Windows' own |
| Updating the drive breaks this PC's sign-in | High | Old file read as is; new half written before the old is deleted; pulled-drive tests |
| One PC erases another's key | High | Separate file, own entry only, byte-identical tests |
| A PC on 1.1.1 turns on sign-in for a shared drive | Med | It can only replace `windows.key`, never the list |
| A lost drive opens every PC | Med | Accepted in the intent; the window and the user guide say to turn it off on each PC |
| No second PC at hand for the real test | Med | Two PCs simulated in the harness; the release waits for task 5 |

## Decisions for the owner (both decided as recommended, 2026-12-25)

1. **A separate file for the list.** *Recommended:* yes. One old PC can't erase the others, and can
   stay on 1.1.1. *Or:* a version 2 of `windows.key`, one file fewer, but 1.1.1 would overwrite it.
2. **At most 8 PCs.** *Recommended:* yes. It keeps the file small and the tile's reader simple.
