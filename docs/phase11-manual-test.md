# Phase 11 manual test: site checks on your real drive

The automated tests cover the rules with a fake network and a fake clock (two weeks pass in seconds),
the check file against Node's own reading of the format, the weekly run inside the browser helper, and
the real request against a local test server. This test checks what only your PC can answer: real DNS
and real HTTPS to your saved sites, from your network, with your real drive.

It runs the new build straight from the project folder. Nothing is installed, and your installed
PlugPass, the browser extension and Windows sign-in stay as they are. The check sends one DNS lookup
and one `HEAD` request per saved site, and nothing else.

You type your PIN only in PlugPass's own window. Never paste it into a chat or a terminal.

## 1. Build

In your project folder, on this branch:

```powershell
.\build.ps1
```

## 2. Note the vault file's fingerprint (read-only)

Plug in your PlugPass drive. Replace `E:` with its letter:

```powershell
Get-FileHash E:\PlugPass\plugpass.ppvault | Select-Object -ExpandProperty Hash
```

Write down the first 8 characters.

## 3. Open Saved logins from the new build

```powershell
& .\bin\PlugPass.exe
```

In the PlugPass window, pick the drive, then **Saved logins...**, and type your PIN.

Expected: the list as before, plus a **Site check** column (empty) and, under the list, **Check every
week whether saved sites still exist (while unlocked)** (not ticked), "Sites haven't been checked yet."
and **Check now**.

## 4. Check now

Click **Check now**. The line under the list counts up ("Checking 3 of 12 sites..."), then the status
line at the bottom says something like "Checked 12 sites (1 not checked). None look gone."

- Expected: no site looks gone (a site needs to fail on 3 days over 2 weeks first).
- Sites on your own network or with an odd port show **Not checked**.
- If it says it couldn't reach the internet, tell me: that would mean the real TLS or DNS path doesn't
  work on your PC.

Tell me the status line exactly (it contains counts only, no site names).

## 5. Turn on the weekly check, then close

Tick **Check every week whether saved sites still exist (while unlocked)**. Close the window, open
**Saved logins...** again (PIN again): the box is still ticked and "Last checked" shows today's date.

If you'd rather not leave it on, untick it now. Both are fine for this test.

## 6. Tell me, and I check read-only

Tell me the drive letter. I will run, read-only:

```powershell
Get-FileHash E:\PlugPass\plugpass.ppvault | Select-Object -ExpandProperty Hash
Get-Item E:\PlugPass\plugpass.ppsites | Select-Object Length, LastWriteTime
```

Pass: the vault fingerprint is unchanged from step 2 (a check never touches your logins), and
`plugpass.ppsites` exists (a few hundred bytes, encrypted).

## If something goes wrong

Nothing here can change your logins. To undo the site checks completely, delete
`E:\PlugPass\plugpass.ppsites`: site checks go back to off, and your saved logins stay as they are.
