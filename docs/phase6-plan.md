# Phase 6 plan: filling logins on real sites (spike)

Status: done 2026-11-28; the owner's real-site test passed (Task 8). Spec: [spec.md](spec.md) section 3, phase 6. Intent:
[intent/password-manager.md](intent/password-manager.md).

## What this phase proves

The two things most likely to sink the password manager, before the vault format is built:

1. **Filling works on real sites**: plain forms, sites built with JavaScript frameworks (React and
   similar ignore a plain `value` change), two-step logins (username page, then password page) and
   login forms inside frames, while hidden frames and look-alike sites get nothing.
2. **The helper can stay unlocked safely**: one long-running helper over `connectNative`, unlocked
   once with the drive's PIN, that forgets everything when the drive is pulled, the PC is locked or the
   browser closes.

Stop and report if either doesn't hold up.

## How it works in this phase

- **Logins come from a temporary spike store** (decision 1): a DPAPI-protected file in
  `%LOCALAPPDATA%\PlugPass\spike-logins.bin`, filled with `PlugPass.exe spike-add-login`, which asks
  for the site, username and password in the helper's own window (never on the command line). Like
  phase 1's spike key, phase 7 deletes this and moves logins onto the drive.
- **Unlocking uses the drive's real PIN**: the first fill after plug-in unlocks the existing key file
  in the PIN window. The helper keeps "unlocked" in memory only and drops it on unplug, lock, sign-out
  or when the browser closes the port.
- **Messages** (new, in `extension/src/protocol.js`): `logins.list {origin}` → usernames only;
  `logins.fill {origin, id}` → one username + password. The origin is always added by the service
  worker from `sender.origin` (the frame's own origin), never by the page. Each message has an id so
  replies on the shared port can't be mixed up.
- **Extension**: a new isolated-world content script (`extension/src/logins.js`) in every `https://`
  frame finds login fields, adds the PlugPass icon, and on a trusted click opens the account list in an
  extension iframe (`extension/picker.html`). The page never sees the list, only the one login filled.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: long-running helper with a login session
Native host keeps one process per port, answers `logins.list` / `logins.fill` from the spike store,
asks the PIN once, and forgets on request (`logins.lock`). Origin checked exactly (scheme, host,
port); `http://`, `null` and malformed origins refused.
- Accept: a test drives the test build over stdin framing with `--key-dir` + a fake PIN prompt: first
  list asks the PIN once, second doesn't; wrong origin gets nothing; after lock the PIN is asked again.
- Files: `host/src/NativeHost.cs`, `host/src/Logins.cs` (new), `host/src/SpikeLogins.cs` (new),
  `tests/host.test.js`. Size: M.

### Task 2: forget on unplug and PC lock
Helper watches for the key drive disappearing (device-change notice plus a 1-second check) and for
lock / sign-out (session-switch events), and drops the unlocked state.
- Accept: test build hook simulates removing the `--key-dir` folder and a lock event; the next
  `logins.fill` asks for the PIN again. Nothing unlocked written to disk (test scans `PLUGPASS_HOME`).
- Files: `host/src/LoginSession.cs` (new), `host/src/Program.cs`, `tests/host.test.js`. Size: S–M.

### Task 3: `spike-add-login` and the spike store
Command opens a small helper window (site, username, password); the store is DPAPI (current user),
versioned (`version: 1`), under `PLUGPASS_HOME` in tests.
- Accept: round-trip tests in the test build; the password never appears in the file's bytes,
  the command line or any output.
- Files: `host/src/SpikeLogins.cs`, `host/src/SpikeAddLoginForm.cs` (new), `tests/host.test.js`.
  Size: S–M.

### Checkpoint A: helper done
Lint, build, all tests; `/security-review` of the helper changes (native host, PIN, session).

**Result (2026-11-28, security-auditor agent):** origin matching held up. Fixed, each with a test:
- must-fix: the key file was read before taking KeyLock, so an unlock could write back a stale copy
  (undoing a PIN change, a new passkey or the wrong-PIN count);
- the drive and the lock screen are now re-checked right before every reply (not only every second);
- the lock-screen check fails closed (a failed or unknown answer counts as locked);
- no PIN window for a site with no saved logins;
- only the requested origin's logins are decrypted into memory;
- a release guard test: the version can't move past 0.3 while the spike store exists.

Left as is for the spike: with two PlugPass drives plugged in at once, the watcher may see the other
one and lock (safe direction).

### Task 4: find login fields
Pure function: given a document, returns the username + password fields of each login form, including
username-only pages (two-step) and forms with no `<form>` element. Skips hidden, disabled, zero-size
and read-only fields.
- Accept: tests on fixture pages (plain, React-style, two-step, no-form, hidden decoy, search box that
  must not match).
- Files: `extension/src/detect.js` (new), `tests/detect.test.js` (new), fixtures in `tests/pages/`.
  DOM for tests: decision 3. Size: M.

### Task 5: icon, account list and fill
Icon inside the username field (closed shadow root); trusted click only; account list in
`picker.html` iframe; fill sets the value through the native setter and fires `input`/`change` so
frameworks see it; never submits. Two-step: the picked account is remembered by id (not password) per
tab for 5 minutes, so the password page fills from the same account.
- Accept: tests for fill events and "no fill on untrusted click"; manual check on the local test pages.
- Files: `extension/src/logins.js` (new), `extension/picker.html`, `extension/src/picker.js` (new),
  `extension/src/background.js`, `tests/extension-scripts.test.js`. Size: M.

### Task 6: frames
Content script in all frames; the service worker uses each frame's `sender.origin` and `frameId`;
`null`-origin, `about:blank` and `data:` frames get nothing; the list says "github.com login, inside
example.com" when the frame's site differs from the tab's; no fill if the frame is hidden, tiny,
transparent or covered (IntersectionObserver v2 `isVisible`; refuse when the browser can't tell).
The WebAuthn path stays top-frame only.
- Accept: tests for each refusal; manual check on the cross-origin and hidden-iframe test pages.
- Files: `extension/src/logins.js`, `extension/src/background.js`, `extension/src/protocol.js`,
  `tests/extension-scripts.test.js`. Size: M.

### Task 7: manifest, test pages and the test extension build
Manifest: `nativeMessaging` + content script on `https://*/*` (all frames) + `picker.html` as a web
accessible resource; `tests/extension.test.js` pins exactly this. Local test pages served by
`tools/test-pages/serve.js` on two ports (two origins, for the frame cases); the **test build of the
extension only** (`bin\test\extension\`) also matches `http://localhost` and `http://127.0.0.1`
(decision 2).
- Accept: manifest test passes; the real `bin\extension\` has no `http://` match (test checks the
  built output); all six test pages behave as expected in the built-in browser.
- Files: `extension/manifest.json`, `build.ps1`, `tests/extension.test.js`, `tools/test-pages/*`.
  Size: M.

### Checkpoint B: ready for the owner's test
Lint, build, all tests; `/security-review` (security-auditor agent) of the extension changes; fix all
must-fix items with tests. Write `docs/phase6-manual-test.md`.

**Result (2026-11-28):** browser check with the `?harness` fake extension in a real Chromium: icon,
list and fill on the plain and React-style pages; a visible cross-origin frame fills (with the "login,
inside ..." note); a frame covered by a see-through layer and a frame at opacity 0.2 are refused.
Security review (security-auditor agent): nothing must-fix. Fixed, with tests: the icon's host is a
plain `div` (a page-defined custom element could reach the closed shadow root); fields, form target and
(in frames) visibility are re-checked when the fill arrives; no fill into a form that sends to another
site; the security-key path only takes messages from the Google/webauthn.io pages; fills go to the exact
document (`documentId`); helper requests time out; the dev server checks the Host header.

### Task 8: owner's real test (you, with my steps)
In your normal browser profile (decision 4), with your OK: re-register the helper (it's a changed exe),
load the extension, add one test login and one login for a real site of your choice with
`spike-add-login`, then: fill on the local test pages, fill on the real site, two accounts on one
site, pull the drive and check the PIN is asked again, Win+L and check again. I verify with read-only
checks; results recorded in this file.

**Results so far (2026-11-28, github.com, Brave, normal profile):**
- Icon on the real login page; "No saved login" with no PIN window before anything was saved: pass.
- One login: PIN window on the icon click, then both fields filled, nothing submitted; GitHub accepted
  the password (went on to its own email-code step, where PlugPass showed no icon): pass.
- Two logins: the account list under the field; picking the second filled both fields: pass.
- Unplug and re-plug the drive: PIN asked again: pass.
- Read-only check: `spike-logins.bin` holds no readable username, site name or JSON: pass.
- **Bug 1 (fixed, 9b99617):** the icon appeared in github.com's home-page sign-up email box. A lone
  email box now needs a sign-in sign and never counts with a sign-up sign.
- **Bug 2 (fixed):** Win+L didn't ask for the PIN again. With the drive in, PlugPass's Windows sign-in
  unlocks the PC in under a second, and the 1-second check never saw the lock, so the drive alone
  would have given the passwords. The helper now takes Windows' lock / sign-out / disconnect notices
  (`SessionEvents`) and doesn't stay unlocked if it can't get them. Re-tested by the owner: Win+L
  (with the drive signing straight back in) now asks for the PIN again: pass.
- **Security review of both fixes (security-auditor agent).** Fixed, each with a test:
  - must-fix: a lock while the PIN was being typed (or PBKDF2 running) was lost, so that unlock
    survived it; locks are now counted and an unlock that saw one is thrown away;
  - if the lock-notice window can't register, the helper says so before any PIN window (registration
    is retried for about 30 s) instead of asking the PIN and failing;
  - another program can't close the lock-notice window; if it's destroyed anyway, or its message
    loop dies, the helper locks and stops counting as registered;
  - detection: strong sign-in signs (autocomplete="username", a sign-in form action/name/id, a field
    named for login) win over a "Create account" button in the same form, so two-step pages like
    Google's, Microsoft's and Amazon's still get the icon; sign-up wording is read only from the form
    and its submit button; looser words tightened (`/author/`, `joint`).
- Re-tested by the owner with the reviewed build: Win+L asks for the PIN again: pass. Google sign-in
  with the PlugPass drive still works: pass.

**Phase 6 result:** both assumptions hold. Filling works on a real site (plain fill, account list,
nothing submitted), and the helper stays unlocked safely: once per plug-in, forgotten on unplug and on
any lock, including one the drive's own Windows sign-in ends in under a second. Next: phase 7 (the
vault on the drive).

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| A site's framework ignores the filled value | Med | Native setter + `input`/`change`; record failing sites, don't hack per site in the spike |
| MV3 service worker or port closes unexpectedly | Med | Reconnect on demand; the helper relocks when the port closes (safe direction) |
| Page overlays trick the user into clicking the icon | High | Trusted clicks only, visibility check, list in an extension iframe the page can't script |
| Wider permissions alarm the browser / store review | Low | Not published to a store; permissions pinned by test |
| Session-switch events missed while the helper has no window | Med | Hidden message window; plus the 1-second drive check |

## Decisions for the owner

1. **Where the spike logins live:** *Recommended:* a temporary DPAPI file on this PC, deleted in
   phase 7, so this phase tests only filling and the session. *Or:* build the drive vault now (phases
   6 and 7 together: bigger, slower to the first real test).
2. **Local test pages over `http://localhost`:** *Recommended:* allowed only in the test extension
   build, so the real extension never fills on `http://`. *Or:* a local `https://` server with a
   self-signed certificate (browser warnings each time).
3. **DOM for the detection tests:** *Recommended:* add `jsdom` as a dev dependency (tests only, never
   shipped, checked by `npm audit`). *Or:* hand-written fake DOM objects (no new dependency, weaker tests).
4. **Browser for your real test:** *Recommended:* a new, separate Brave profile with no other
   extensions or saved passwords. *Or:* your normal profile.

**Changed 2026-11-28 (decision 2):** the browser only ever talks to the registered *real* helper, which
refuses `http://`, and the test helper must never be registered. So the local test pages are used with
the automated tests and the `?harness` fake extension (`node tools/serve-test-pages.mjs`); the owner's
real test covers real `https://` sites only. No test build of the extension is made.

**Decided 2026-11-28:** 1 temporary DPAPI file on this PC; 2 `http://localhost` only in the test
extension build; 3 add `jsdom` as a dev dependency; 4 **the owner's normal browser profile**. For 4,
the spike extension can read login fields on every `https://` page in that profile while it's loaded,
so the manual test steps say to remove it (or switch it off) as soon as the test is done, and the
spike store holds only the one test login and the one real login chosen for the test.
