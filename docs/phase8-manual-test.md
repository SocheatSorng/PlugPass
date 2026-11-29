# Phase 8 manual test: save after login

The automated tests cover catching a sign-in on the local test pages (jsdom), the service worker's
pending attempts, and the helper's save request with fake drives. This test checks what only a real
browser, your real drive and a real site can answer.

You type your PIN, passphrase and site passwords only in PlugPass's own windows or the site's own
login form. Never paste them into a chat or a terminal.

## 1. The local test pages (fake extension, nothing installed)

The real extension runs only on `https://` pages, so the local pages are tried with the harness (a
fake extension: it shows a line at the top of the page instead of the PlugPass window).

```powershell
node tools/serve-test-pages.mjs
```

Open each page with `?harness` at the end, type any username and password, and sign in:

| Page | Expected |
|---|---|
| `http://localhost:8411/tools/test-pages/save-spa.html?harness` | "Harness: PlugPass would offer to save the login ..." after the form hides |
| `http://localhost:8411/tools/test-pages/save-post.html?harness` (try Enter, then try the button) | the same line on the "Signed in" page |
| `http://localhost:8411/tools/test-pages/save-fail.html?harness` | "Incorrect username or password." and no harness line |
| `http://localhost:8411/tools/test-pages/save-fake.html?harness` (just wait) | no harness line |
| `http://localhost:8411/tools/test-pages/save-signup.html?harness` (both forms) | no harness line |

Stop the server with Ctrl+C.

## 2. Install this build (your Windows account only)

Close Brave (and Chrome/Edge if open), then in your project folder, on branch `phase8-save`:

```powershell
.\build.ps1
```

```powershell
.\bin\PlugPass.exe install
```

Open `brave://extensions` and click the **reload** arrow on PlugPass. Plug in your PlugPass drive.

## 3. A login that's already saved: no offer

1. Sign out of GitHub. On the login page, type your username and password yourself (don't use the
   PlugPass icon) and sign in.
2. **Expected:** if PlugPass was already unlocked (you used the icon earlier in this browser session):
   no PlugPass window at all. If it was locked: **Save this login for github.com?**; click **Save**,
   type your PIN. **Expected:** no change (the login was already saved as typed); nothing else asked.

## 4. A wrong password: no offer

1. Sign out. Type your username and a wrong password, sign in. **Expected:** GitHub says the password
   is wrong, and no PlugPass window appears (wait 30 seconds).
2. Then sign in with the right password. **Expected:** as in step 3.

## 5. A changed password: Update

This changes only what's saved on the drive, never your GitHub password.

1. PlugPass → **Saved logins...** → PIN → select your GitHub login → **Edit...** → set the password to
   `not-my-real-password` → **Save**. Close the window.
2. Sign out of GitHub, type your real username and password, sign in.
3. **Expected:** **Update the saved password for <your username> on github.com?** (if PlugPass was
   locked: first **Save this login for github.com?**, then your PIN, then the Update question). Press
   **Enter**. **Expected:** the window closes and nothing changes (Enter means **Not now**).
4. Sign out and sign in again by typing. **Expected:** no PlugPass window (GitHub is declined until
   PlugPass locks).
5. Lock the PC (Win+L) and unlock it. Sign out and sign in again by typing. **Expected:** the Update
   question again. Click **Update**.
6. Sign out, click the PlugPass icon, pick your account, sign in. **Expected:** signed in (the real
   password was saved).

## 6. A new login (optional, with your second account)

1. Sign out, type your second account's username and password, sign in.
2. **Expected:** **Save this login for github.com?** with that username. Click **Save** (PIN if asked).
3. Sign out and click the PlugPass icon. **Expected:** both accounts in the list.

## 7. Without the drive

Pull the drive out. Sign out and sign in by typing. **Expected:** no PlugPass window.

## Results

**2026-11-29, Brave, the owner's drive, GitHub** (build of commit 77eab09, installed and checked
to match `bin\`):

- Step 2: installed; the installed helper and extension were the same files as this build (checked).
- Step 3 (PlugPass locked): typing the username and password on GitHub went to GitHub's device
  check page (the login form went away), and PlugPass asked **Save this login for github.com?**
  (your GitHub username). After **Save** and the PIN, the saved password turned out to differ from
  the one GitHub had just accepted (the copy on the drive was old), so PlugPass asked separately
  **Update the saved password for <username> on github.com?**. **Update** rewrote the vault (checked:
  `plugpass.ppvault` written at 1:57:44 PM, the previous file kept as `plugpass.ppvault.bak`). This
  covered step 5's locked-vault path for real.
- Fill with the icon after the update: signed in, no PIN window (still unlocked).
- Step 3 again, unlocked and the same login: no PlugPass window.
- Step 4, wrong password: GitHub's error, no PlugPass window.
- Step 7, drive pulled: no PlugPass window.
- Not done: step 5 items 3-5 (Enter = Not now, quiet until the PC locks; covered by the automated
  tests) and the optional step 6 (second account). The owner reported the local harness pages
  (step 1) together with the rest as working.
- Seen on the way: Brave's own password manager offered to save at the same time ("No thanks" in
  Brave's bubble). Not a PlugPass issue; Brave's offer can be turned off in Brave's settings.
