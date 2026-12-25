# Spec delta: one drive, several PCs (phase 12)

Status: implemented in 1.2.0. Plan: [phase12-plan.md](phase12-plan.md).

Agreed intent: [intent/several-pcs.md](intent/several-pcs.md). Changes [spec.md](spec.md) section 2,
"Windows: sign-in tile". Everything not changed here is inherited from `spec.md`, including its
Boundaries.

## Objective

The same PlugPass drive signs the owner in to Windows on each of their PCs. Setting up, updating or
turning off one PC never changes another PC's sign-in.

## Current behaviour (1.1.1)

- The drive holds one Windows key in `PlugPass\windows.key` (64 bytes, v1): an enrolment ID and a
  32-byte key K. The PC holds the matching half, the encrypted password, in
  `HKLM\SOFTWARE\PlugPass\SignIn` under that ID.
- Turning on a second PC overwrites the file. The first PC goes back to the password, with no warning.
- **Bug:** the window decides "ON for this drive" from the file existing, without checking that the key
  belongs to this PC. On a PC that has the tile for another drive it can say ON when it isn't, and
  "Turn off" there deletes the other PC's key. This phase fixes it.

## New behaviour

### The drive file: `PlugPass\windows.keys` (new, format v1)

A new file next to the old one, not a new version of it. PlugPass 1.1.1 overwrites a `windows.key` it
can't read, so putting every PC's key in there would let one old PC erase them all.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `"PPWINKYS"` |
| 8 | 1 | version = 1 |
| 9 | 1 | number of entries, 0 to 8 |
| 10 | 6 | reserved, 0 |
| 16 | 80 each | entries |

Each entry: enrolment ID (16), K (32), name length in UTF-16 units (2, little-endian, 0 to 15), PC name
(30, UTF-16LE, padded with 0). The file is exactly `16 + 80 × entries` bytes, 656 at most.

- K is random for every PC. The PC half (registry blob) keeps its format, v1.
- The name is the Windows computer name (15 characters at most). It is only a label: nothing trusts it,
  and it is shown with control and text-direction characters removed.
- No user name, password or SID is in the file.
- Writes go to a temp file, are flushed, then renamed, after re-reading the file under a lock of their
  own (the key file's lock, held by an elevated window, could refuse the browser's PlugPass). A pulled
  drive leaves the old or the new file.
- **Wrong length, magic or count:** no entry is used, and Windows shows its normal sign-in. The window
  says the list is damaged and asks before starting a new one.
- **Newer version:** never overwritten. The window says it was made by a newer PlugPass.

### The old file: `windows.key`

- Still read by the new tile, so the current drive keeps working with nothing to do.
- **Its own PC** clicks "Update" (or turns sign-in on again): the key moves to `windows.keys`, then the
  old file is deleted.
- **Any other PC** never writes or deletes it, unless the owner removes it from the list. It shows as
  "A PC set up with PlugPass 1.1.1 or older".
- So one PC can stay on 1.1.1 and keep signing in. Every other PC sharing the drive needs the new version.

### Sign-in tile

- For each removable FAT32/exFAT drive it checks every entry in `windows.keys`, then `windows.key`. It
  uses the first one whose ID is on this PC, isn't marked rejected, and decrypts. An entry that fails is
  skipped, so it can't hide a good one after it.
- Only the matching key stays in memory. The rest of the file is wiped at once.
- Unchanged: automatic sign-in, only the enrolled user on the lock screen, a rejected password is never
  retried, and Windows' own sign-in options are never hidden.

### Windows sign-in window

- **ON** only when an entry on the drive matches this PC's registry.
- A list, "This drive signs in to:", with each PC's name. This PC comes first, marked "(this PC)".
- **Turn on / Update** adds or replaces this PC's entry only.
- **Turn off** removes this PC's entry only.
- **Remove...**, for another PC in the list, asks first: "This drive will no longer sign in to NAME. If
  someone may have a copy of this drive, also click "Turn off for all drives" on that PC."
- **Turn off for all drives** works as today for this PC, and also removes this PC's entry from the
  drive the window was opened for. It works even when that drive can't be read or changed.
- When **Turn off** can't change the drive (also when it was pulled out), this PC is still turned off, and the window says that the key
  is still on the drive.
- A damaged list is replaced only after a question that also covers old copies of the drive.
- With 8 PCs in the list, turning on another says to remove one first.
- The warning becomes "Anyone who has this drive can sign in to every PC in this list."
- A reinstalled PC shows its old name without "(this PC)". The owner removes that entry; PlugPass
  doesn't guess, because two PCs can have the same name.

## Security notes

- Each K opens only its own PC's half, which only SYSTEM and Administrators on that PC can read.
- Any PC the drive is plugged into can copy all the keys on it. A copy is useful only to someone who can
  also reach one of those PCs. Accepted in the intent: all the PCs are the owner's own.
- The tile reads this file as SYSTEM on the sign-in screen, so the parser is the riskiest code here:
  fixed-size buffer, exact length check, no allocation sized from the file.

- The window runs elevated, so it never deletes anything on a drive that can hold links (only FAT32 and
  exFAT are accepted) or through a linked folder.
- Replacing a key links the old and new halves in the registry until it is done, so an update that was
  cut off can't leave an old copy of the drive working after "Turn off".

## Testing strategy

- **Two PCs on one machine:** two throwaway registry keys (`PLUGPASS_TEST_REGKEY`) and one folder as the
  drive. A test-build-only `PLUGPASS_TEST_PCNAME` sets the PC name.
- **Independent check:** Node parses and builds `windows.keys` from this spec, and both the helper and
  the C++ tile must agree with it.
- **Hostile files** through the harness: every truncated length, wrong counts, oversized files, random
  bytes. The result is always "no tile", never a crash.
- **Never** the owner's real drive, registry or sign-in screen in automated tests.
- **Owner's real test** on two PCs, with steps, after the security review.

## Success criteria

- One drive enrolled on PC A and then PC B signs in on both (harness), and on two real PCs.
- Update, Turn off, Remove and a changed password on one PC leave the other PC's entry byte-identical
  and still signing in.
- A 1.1.1 drive signs in with the new version before any change to it, and after "Update".
- After PC B is added to a 1.1.1 drive, `windows.key` is byte-identical, so PC A still works on 1.1.1.
- On a PC that isn't in the list, the window says off, and "Turn off" isn't offered.
- No user name or password appears in either drive file (marker strings).
- Every damaged-file case shows no tile, and the password path is untouched.
- Lint, build and all tests pass; the security review has no open must-fix items.

## Boundaries (deltas)

- **Always:** change only this PC's entry, unless the owner removes another one from the list.
- **Ask first:** installing the new tile on a real PC; more than 8 PCs; storing anything else about a PC
  on the drive.
- **Never:** put a user name, password or SID on the drive; overwrite a newer file version; let a drive
  problem delay or block Windows' own sign-in.

## Out of scope (deferred)

- A PIN at Windows sign-in: the owner chose no typing.
- Several accounts on one PC: the owner has one per PC.
- Turning off a lost drive on every PC at once: needs a network service.
- Work or Microsoft accounts: a different sign-in method.
