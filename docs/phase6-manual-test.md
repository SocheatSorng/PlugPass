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

```powershell
& "$env:LOCALAPPDATA\Programs\PlugPass\PlugPass.exe" spike-add-login
```

In the window, add:

1. The site you chose, exactly as the address bar shows its origin, for example
   `https://github.com` (no path), with your real username and password.
2. A second, made-up account for the same site (for example `test-second@example.com` / `nothing`),
   so the account list appears.

Click **Save login** after each, then **Close**.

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
