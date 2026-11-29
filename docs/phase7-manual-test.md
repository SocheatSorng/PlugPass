# Phase 7 manual test: the vault on your drive

The automated tests cover the vault file, its crypto, cut-off saves, damaged files, two writers, the
passphrase rules and back-off, and the helper's unlock rules, all on fake drives. This test checks what
only your real drive, your real browser profile, a second Windows account and a real site can answer.

You type your PIN and passphrase only in PlugPass's own windows. Never paste them into a chat or a
terminal.

## 1. Install this build (your Windows account only)

Close Brave (and Chrome/Edge if open), then in your project folder, on branch `phase7-vault`:

```powershell
.\build.ps1
```

```powershell
.\bin\PlugPass.exe install
```

Open `brave://extensions` and click the **reload** arrow on PlugPass.

## 2. Create the vault and move the phase 6 test logins

1. Plug in your PlugPass drive. Start menu > **PlugPass**. Pick the drive. **Expected:** a
   **Saved logins...** button next to **Change PIN...**.
2. Click **Saved logins...**. **Expected:** the window **Save logins on this drive**.
3. Type your PIN. Click **Suggest**. **Expected:** both passphrase boxes fill with five words joined
   by `-`, shown in plain text. (Or type your own: try `password1234` first. **Expected:** "That is
   one of the most common passwords".)
4. Click **Create**. **Expected:** **Write down your passphrase**, showing it once. Write it on paper.
   Click **Copy**. **Expected:** "Copied. PlugPass clears the clipboard in 60 seconds." Paste it into
   Notepad to check, close Notepad without saving, wait a minute, and paste again. **Expected:**
   nothing is pasted.
5. Click **I've written it down**. **Expected:** "PlugPass found 2 test logins from phase 6 on this
   PC. Move them...?" Click **Yes**. **Expected:** "2 moved."
6. **Expected:** the **Saved logins** window lists your GitHub login and `test-second@example.com`.
   `%LOCALAPPDATA%\PlugPass\spike-logins.bin` is gone, and the drive has `PlugPass\plugpass.ppvault`.

## 3. Fill on GitHub from the vault

1. Close PlugPass setup. Open GitHub's login page and click the PlugPass icon in the username field.
   **Expected:** the PIN window. Type your PIN.
2. **Expected:** both accounts listed. Pick yours, press **Sign in**. **Expected:** signed in.
3. Sign out, open the login page again, and click the icon. **Expected:** no PIN window this time.

New in phase 7: once the drive has saved logins, clicking the icon on a site with nothing saved
asks for the PIN first (PlugPass can only see which sites the vault holds after it is opened). A
drive without saved logins still answers "nothing saved" without a PIN.

## 4. Add, edit and delete in the window

1. PlugPass → **Saved logins...** → type your PIN. **Expected:** the list.
2. **Add...**: Site `example.com/login`, Username `manual-test`, Password `pw-manual-1`, **Save**.
   **Expected:** the list shows `example.com  manual-test` (the site became `https://example.com`).
3. Select it, **Edit...**. **Expected:** the password shows as dots until you tick **Show password**.
   Change it to `pw-manual-2`, **Save**.
4. Type `manual` in **Search**. **Expected:** only that login.
5. **Delete**. **Expected:** "Delete the login for manual-test on example.com? This can't be undone."
   with **No** selected. Click **Yes**. **Expected:** it's gone; the count drops by one.
6. Delete `test-second@example.com` the same way, so only your real login is left.

## 5. "Another PC": a second Windows account (decision 3)

You create and use the account yourself; it gets its own PlugPass install and its own keys, so the PIN
doesn't work there.

1. Settings > Accounts > **Family & other users** > **Add someone else to this PC** (a local account
   without a Microsoft account is enough). Sign out and sign in to the new account.
2. Copy `dist\PlugPass-<version>.zip` from your project folder to the new account (for example via
   `C:\Users\Public`), unzip it, double-click `PlugPass.exe`, click **Install**, and load the extension
   in Brave as the installer shows.
3. Plug in the drive and open GitHub's login page; click the icon. **Expected:** **not** the PIN
   window but **Open your saved logins for github.com?** asking for the vault passphrase.
4. Type a wrong passphrase twice. **Expected:** "That passphrase doesn't open..." and the **Open**
   button counting down ("Wait 1 s", then "Wait 2 s").
5. Type the right one. **Expected:** your account; the fill works.
6. PlugPass setup there → **Saved logins...** → **Expected:** the passphrase window, then the list.
   Close it. Sign out of the second account and back in to yours.

## 6. Change the PIN: the vault still opens

1. PlugPass → **Change PIN...** and change your PIN.
2. **Saved logins...** with the **new** PIN. **Expected:** the list opens.
3. GitHub: unplug and replug the drive, click the icon, new PIN. **Expected:** the fill works.

## 7. Pull the drive while saving

1. **Saved logins...**, select your login, **Edit...**, add `x` to the end of the password.
2. Click **Save** and pull the drive out at the same moment.
3. Plug it back in, PlugPass → **Saved logins...**. **Expected:** it opens (perhaps with "The saved
   logins file on this drive was damaged, so PlugPass opened its backup copy"). The password is either
   the old one or the one with `x`. Never an error with nothing to open.
4. Put the right password back (**Edit...**), and check the fill on GitHub still signs you in.

## 8. Win+L

1. Open **Saved logins...** and leave it open. Press **Win+L** and unlock. **Expected:** the window
   has closed.
2. GitHub: click the icon. **Expected:** the PIN window again (the browser's unlock was forgotten too).

## 9. Tell me

For each step: what happened, and anything unexpected (wording, layout, a window behind another, a
slow step). I then check read-only: the vault file holds no readable password, `spike-logins.bin` is
gone, and nothing else was written outside `%LOCALAPPDATA%\PlugPass` and the drive's `PlugPass`
folder.

Afterwards you can remove the second Windows account (Settings > Accounts > Family & other users).
