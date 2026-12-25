# Intent: one USB drive signs in to Windows on several PCs

Confirmed with the owner on 2026-12-25. Extends the Windows sign-in part of
[usb-security-key.md](usb-security-key.md), which had other PCs out of scope. The Google security key
and saved logins stay as they are.

- **Outcome:** one PlugPass USB signs the owner in to Windows on each of their PCs, instead of only
  the last one set up.
- **User:** the owner, on two or three PCs that only they use, with one local Windows account on each.
- **Why now:** turning on Windows sign-in on a second PC silently replaces the first PC's key on the
  drive.
- **Success:** with the same USB, both PCs unlock without typing. Turning on, updating or turning off
  one PC never affects another. The Windows sign-in window lists the PCs by name, marks this one, and
  can remove an old one.
- **Constraint:** the Windows password always works, and a damaged or older drive never blocks
  sign-in. The owner's current drive keeps working without setting it up again. The new key file gets a
  version number. User names and passwords never go on the drive. Every PC that shares the drive needs
  the new PlugPass version.
- **Accepted trade-offs:** whoever finds the drive could sign in to any of these PCs they can reach,
  and can read the PC names. After losing a drive, the owner clicks "Turn off for all drives" once on
  each PC.
- **Out of scope:** a PIN at Windows sign-in, several accounts on one PC, work or Microsoft accounts,
  turning off a lost drive on all PCs at once, any change to the Google key or saved logins.
