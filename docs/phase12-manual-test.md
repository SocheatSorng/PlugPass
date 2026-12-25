# Phase 12 manual test: one drive, two PCs

The automated tests play several PCs with fake data. This test checks what only real PCs can answer: your
real drive, the real sign-in screen, and two PCs sharing one drive. You install the app and type every
password yourself, only in PlugPass's own window or on Windows' sign-in screen. Never paste one into a chat
or a terminal.

"PC 1" is the PC that already uses the drive. "PC 2" is your other PC.

You need about 20 minutes, and on both PCs:

- a **local** Windows account (not a Microsoft account) with a password you know, and administrator rights;
- [the recovery page](windows-signin-recovery.md) on your phone or on paper;
- a restore point, made before you start: Start menu → type *Create a restore point* → *Create...*. If the
  button is grey, select drive C: and turn protection on with *Configure...* first.

If anything looks wrong, stop, sign in with your password, and tell me the step number and what you saw.

## 1. Build the zip (PC 1)

In your project folder, on this branch:

```powershell
.\build.ps1
```

`dist\PlugPass-1.2.0.zip` is the file for both PCs. Copy it to PC 2, for example on the drive itself, beside
the `PlugPass` folder.

## 2. PC 1: the drive still works before anything on it changes

1. Unzip the file to a new folder, run `PlugPass.exe` and click **Update**.
2. Start menu → **PlugPass**. It says the Windows sign-in tile is from an older PlugPass: click **Update**
   and approve the Windows prompt.
3. With the drive plugged in, press Win+L. Expected: it unlocks by itself.

## 3. PC 1: update the drive

1. Start menu → **PlugPass** → pick the drive → **Windows sign-in...**. Expected: "Windows sign-in is ON
   for this drive.", and a list with this PC's name and "(this PC)".
2. Type your Windows password and click **Update**. Expected: "Done.", and the same list.
3. Press Win+L. Expected: it unlocks by itself.

## 4. PC 2: turn it on

1. Unzip the file, run `PlugPass.exe` and click **Install**. (Windows may warn about an unknown app: *More
   info* → *Run anyway*.) The browser extension isn't needed for this test.
2. Plug in the drive. Start menu → **PlugPass** → pick the drive → **Windows sign-in...**. Expected: it is
   off on this PC, and the list shows PC 1 with a **Remove...** button. Don't click **Set up drive**: the
   drive is already set up.
3. Type **PC 2's** Windows password and click **Turn on**. Expected: PC 2 comes first with "(this PC)", and
   PC 1 is still in the list.
4. Press Win+L. Expected: it unlocks by itself.

## 5. PC 1 still works

1. Plug the drive into PC 1 and press Win+L. Expected: it unlocks by itself.
2. Open **Windows sign-in...** again. Expected: both PCs, PC 1 marked "(this PC)".

## 6. The password always works

On each PC: pull the drive out, press Win+L, and sign in with your password.

## 7. Turning one PC off leaves the other on (the 1.1.1 bug)

1. On PC 2: **Windows sign-in...** → **Turn off**. Expected: only PC 1 is left in the list.
2. On PC 1 with the drive: Win+L. Expected: it unlocks by itself.
3. On PC 2, turn it on again if you want to keep using it there.

## Afterwards

- Tell me which steps passed. I then check PC 1 with read-only commands.
- To undo everything on a PC: **Windows sign-in...** → **Turn off for all drives**. Your password is never
  changed by PlugPass.
- Delete the zip from the drive.
