# Phase 6 manual test: filling logins on a real site

The automated tests and the local test pages (`node tools/serve-test-pages.mjs`, `?harness`) cover
login detection, framework-style pages, decoys, frames and the account list. This test checks what
only your real browser, your real drive and a real site can answer: the PIN window, staying unlocked,
forgetting on unplug and Win+L, and filling a real site's login form.

In phase 6 the saved logins are **not on the drive yet**: they live in a temporary file on this PC,
`%LOCALAPPDATA%\PlugPass\spike-logins.bin`, protected by your Windows account. The drive and its PIN
unlock them. Phase 7 moves them onto the drive and deletes this file.

You decided to test in your normal browser profile. While this test build is installed, the extension
can see login fields on every `https://` page; it only fills when you click its icon.

## 1. Install this build (updates your installed PlugPass, your Windows account only)

Close Brave (and Chrome/Edge if open), then in your project folder, on branch `phase6-passwords`:

```powershell
.\build.ps1
```

```powershell
.\bin\PlugPass.exe install
```

Then open `brave://extensions` and click the **reload** arrow on PlugPass (it loads from
`%LOCALAPPDATA%\Programs\PlugPass\extension`). The description now mentions saved logins.

## 2. Add test logins

### 2a. Pick the site

Pick one site where you know your password and the login form is on a normal page: GitHub, Reddit or
a forum account work well. **Don't** use Google (PlugPass's security-key path already handles
Google sign-in), your bank, or a site that signs you in through "Continue with Google/Apple" only.

### 2b. Find the site's exact origin

PlugPass matches the site **exactly** (scheme + full host name + port). `https://github.com` and
`https://www.github.com` count as different sites, and so does a separate login host such as
`https://login.example.com`. So copy it from the real login page:

1. In Brave, open the site's **login page** (the one with the username and password boxes), not its
   home page.
2. Click once in the address bar so it shows the full address, for example
   `https://github.com/login?return_to=...`.
3. The origin is everything before the first `/` after the host name: here `https://github.com`.
   Keep `www.` or a `:port` if the address has them; drop the path, `?` and `#` parts.

If the login boxes sit inside a frame from another site, the origin is the frame's site; if you're
unsure, pick a different site for this test.

### 2c. Add the two logins

The drive doesn't need to be plugged in for this, and no PIN is asked. In PowerShell:

```powershell
& "$env:LOCALAPPDATA\Programs\PlugPass\PlugPass.exe" spike-add-login
```

A small window, **PlugPass (test login)**, opens with three boxes: **Site** (already holding
`https://`), **Username** and **Password** (shown as dots).

1. **Your real account:**
   - Site: the origin from 2b, for example `https://github.com`.
   - Username: exactly what you type into that site's username box (some sites want the email,
     some the user name).
   - Password: your password for that site. You type it here, in PlugPass's own window; it never
     goes on a command line.
   - Click **Save login** (or press Enter). A green line appears:
     `Saved for https://github.com. Add another, or close.` The Username and Password boxes empty;
     Site stays filled.
2. **A made-up second account** for the same site, so the account list appears:
   - Leave Site as it is.
   - Username: `test-second@example.com`, Password: `nothing`.
   - Click **Save login** again; the same green line appears.
3. Click **Close**.

If a red line appears instead:

| Message | What to do |
|---|---|
| `The site must be an https origin, like https://example.com (no path).` | Remove the path, `?` or `#` part; the site must start with `https://`. |
| `Username and password can't be empty or longer than 1024 characters.` | Fill in both boxes. |
| `The saved test logins can't be read; nothing was changed.` | The test file is damaged: delete `%LOCALAPPDATA%\PlugPass\spike-logins.bin` and add the logins again. |

Good to know:

- Saving the same site and username again replaces that login (to fix a typo in the password).
- The window can't show or delete saved logins. To start over, close it and delete
  `%LOCALAPPDATA%\PlugPass\spike-logins.bin`.
- The file is encrypted with your Windows account (DPAPI); other Windows users on this PC can't read it.

## 3. Fill

1. Plug in your PlugPass drive.
2. Open the site's login page. **Expected:** a small blue key icon at the right of the username field.
3. Click the icon. **Expected:** the PlugPass PIN window. Type your PIN.
4. **Expected:** a list under the field with both accounts. Click your real one.
5. **Expected:** username and password are filled; nothing is submitted. Press the site's own
   **Sign in** button. **Expected:** you're signed in.
6. Sign out of the site, open its login page again and click the icon. **Expected:** no PIN window
   this time; the list appears straight away.

If the site asks for the username and the password on two separate pages: pick your account on the
first page, press **Next**, then click the icon on the password page. **Expected:** the password of the
same account is filled, without the list.

## 4. Forgetting

1. **Unplug and replug the drive**, click the icon. **Expected:** the PIN window again.
2. **Win+L**, unlock Windows, click the icon. **Expected:** the PIN window again.
3. **Unplug the drive** and click the icon. **Expected:** a short note under the field saying no
   PlugPass drive is plugged in; nothing is filled.
4. Open a site you **didn't** save a login for and click its icon (most login pages show one).
   **Expected:** "No saved login for this site on your PlugPass drive." and **no** PIN window.

## 5. Nothing else broke

1. Sign in to Google with your PlugPass security key as before. **Expected:** works as before.
2. If you use Windows sign-in with the drive: sign out and in with the drive. **Expected:** as before.

## 6. Tell me

For each step: what happened, and anything unexpected (wrong field filled, icon in the wrong place, a
site where the fill didn't "take"). I then check, read-only, that the spike file holds no readable
password and that nothing was written elsewhere.

## 7. Afterwards (until phase 7 is installed)

- To stop the extension seeing login fields, switch PlugPass off in `brave://extensions` (this also
  switches off the Google security key) or keep it on until phase 7.
- To go back to the released version: on branch `main`, `.\build.ps1` then
  `.\bin\PlugPass.exe install`, and reload the extension.
- The spike file `%LOCALAPPDATA%\PlugPass\spike-logins.bin` holds your test login. Phase 7 deletes
  it; you can also delete it yourself any time.
