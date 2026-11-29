# Phase 8 plan: save after login

Status: done 2026-11-29 (tasks 1-4 and checkpoint A); waiting for the owner's OK to merge.
Spec: [spec.md](spec.md) section 3 ("Flow", "Save offer"), phase 8. Builds on phase 6 (fill, account
list, the long-running helper) and phase 7 (the vault on the drive, the Saved logins window), which
stay as they are.

## What this phase delivers

After you sign in to a site by typing, PlugPass offers to keep the login on your drive:

- **New login:** "Save this login for github.com?" with the username, in the helper's own window.
- **Changed password:** "Update the saved password for <username> on github.com?".
- **Same as saved:** nothing is asked.
- **Several accounts per site:** a new username is a new login; the fill list already offers them all.
- **Declined:** nothing is kept anywhere, and PlugPass doesn't ask again for that site this session
  (per login in the decision; per site after the checkpoint A review, so a page can't get around it).

No new extension permissions: the logins content script already runs on `https://*/*` in every frame.

**Riskiest first:** telling a real sign-in from a failed one or a page's fake. Offering after a wrong
password saves a wrong password; offering on a page's script-made "submit" lets any page pop PlugPass
windows. Task 1 proves the detection on the local test pages before any window or vault write is built.
Stop and report if it doesn't hold up.

## Design

**Catching the sign-in (content script, every https frame):**

1. A sign-in attempt is a `submit` of a login form, a trusted click on its submit button, or a trusted
   Enter in its password field. Script-made events don't count: the attempt must follow a trusted
   click or key press inside that form (within 1 second).
2. At that moment the script reads the username and password fields (the same login-form detection
   as filling). Nothing is read before an attempt, and an empty password is ignored.
3. Not offered: `http://` pages, opaque or `null` origins, forms that post to another site (the same
   rule as filling), fields over 1024 characters, sign-up and change-password forms (decision 5).
4. **Did it work?** (decision 1) The attempt is sent to the service worker as "pending". The offer is
   made only if, within 30 seconds, the login form goes away: the tab's top frame loads a new document
   with no visible password field, or (single-page sites) the password field is removed or hidden.
   A login form still on screen (an error message, a wrong password) means no offer.

**The service worker** keeps one pending attempt per tab, in memory only (never `chrome.storage`),
with the frame's `sender.origin` (never anything the page says). It is dropped after the offer, after
30 seconds, on a new attempt, or when the tab closes.
- **Two-step logins:** a username-only page's attempt is remembered (username only, 5 minutes, same tab
  and origin, as the fill does); the password page's attempt picks it up.
- **Declined logins** (origin + username) are remembered in memory until the browser closes or the
  helper locks (unplug, Win+L), so a site doesn't ask again on every sign-in (decision 3).
  *Built:* the helper keeps this list, not the service worker: only the helper sees the lock, and an
  MV3 service worker can be stopped and restarted (losing its memory) at any time. The helper answers
  a declined login with `declined` and shows nothing.
- **Did it work, after a new page:** the service worker hears `chrome.tabs.onUpdated` (status
  `complete`, no extra permission) and asks the attempt's frame (`logins.check`) whether a password
  field is on screen after the page settles (1 s and 2.5 s). Single-page sites send `logins.gone`
  once the password field has been removed or hidden for 2 seconds (a form hidden only while the
  request runs comes back, and isn't "gone").
- At most one save request is open at a time.

**The helper** gets a new request `{ type: "logins.save", origin, username, password, seq }`:

1. No drive, or a drive without a vault: answers `skipped`, shows nothing.
2. Compares with the vault **only when it is already unlocked**; otherwise it doesn't know yet.
3. Shows the save window (decision 2). "Save"/"Update" first; only then, if the vault is locked, the
   usual PIN or passphrase window. "Not now" asks for nothing.
4. After unlocking: same login already saved → `same`, nothing written. Otherwise it re-reads the vault
   (`Refresh`, under the key lock), adds or updates, and saves with the phase 7 safe write.
5. The username can be edited in the save window when the page had none (decision 4); the password is
   never shown there.
6. The password stays only in the request's memory; the helper clears it after answering.

**Save window** (`SaveLoginForm`, the helper's own window, topmost, like the PIN window): site (and
"inside <site>" for a frame, as the account list says), username, and the buttons **Save** /
**Not now** (**Update** / **Not now** for a changed password). "Not now" is the default button, so an
Enter meant for the page never saves. A page can't click it.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: catch the sign-in and tell success from failure (the risky one)
`extension/src/save.js` (new, content script): attempts, trusted-gesture rule, reading the fields,
the "did it work?" signals. New local test pages: a form that posts to a "signed in" page; a
single-page login that hides its form; a login that fails and shows an error; a two-step login; a page
that fakes a submit from script; a sign-up form.
- Accept (jsdom, as `tests/logins-content.test.js`, and the test pages in the test extension build):
  - a real sign-in on each kind of page reports exactly one attempt with the right fields;
  - the failing login, the script-made submit and the sign-up form report none;
  - a password field that is still visible after 30 seconds means no offer;
  - nothing is read from the fields before an attempt.
- Files: `extension/src/save.js`, `extension/manifest.json` (add the script to the existing content
  script entry), `tools/test-pages/*`, `tests/save-content.test.js`. Size: M.

### Task 2: the service worker's pending attempts
`extension/src/logins-bg.js`: pending per tab, success signal, two-step username, declined list,
one open request at a time, the `logins.save` request to the helper.
- Accept (as `tests/logins-bg.test.js`): the origin is always `sender.origin`; an attempt from one tab
  or origin is never offered for another; expired, replaced and closed-tab attempts are dropped; a
  declined login isn't offered again until lock; nothing is put in `chrome.storage`.
- Files: `extension/src/logins-bg.js`, `extension/src/background.js`, `tests/logins-bg.test.js`. Size: M.

### Task 3: the helper saves, with its own window
`host/src/LoginSession.cs` (`logins.save`), `host/src/SaveLoginForm.cs` (new), the scripted prompt for
tests (`PLUGPASS_TEST_SAVE=save|notnow`).
- Accept (as `tests/logins.test.js`, fake drives only):
  - save a new login, then it fills; update a changed password; same login: no window, nothing written;
  - "Not now": the vault file is byte-for-byte unchanged and no PIN window was shown;
  - locked vault: the save window comes first, then the PIN window;
  - no drive or no vault: `skipped`, no window;
  - two accounts on one site both kept and both offered;
  - http, look-alike and oversized requests refused;
  - the password never appears in output, logs or the command line.
- Files: `host/src/LoginSession.cs`, `host/src/SaveLoginForm.cs`, `host/src/PinForm.cs`
  (`IPinPrompt.AskSave`), `host/src/Program.cs`, `tests/logins.test.js`. Size: M.

### Checkpoint A: ready for the owner's test
Lint, build, all tests; security review (security-auditor agent) of the capture, the service worker's
memory and the save request; UI pass on the save window (winforms-ui-designer agent, harness in
`tools/ui-harness/`); fix all must-fix items with tests. Then README ("Saved logins": saving after
sign-in) and `docs/phase8-manual-test.md`.

### Task 4: owner's real test (you, with my steps)
On the local test pages first (save, update, failed login, two-step, decline), then on GitHub: sign in
by typing with a login that's already saved (expected: no offer), and with your second account if
you want to see an offer on a real site. I check results read-only, and the results are recorded here.

*Done 2026-11-29:* save, the locked-vault Update, fill after the update, no offer for the same login,
a wrong password or no drive all worked on GitHub in Brave. Details:
[phase8-manual-test.md](phase8-manual-test.md#results).

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| A failed sign-in is offered and a wrong password saved | High | Offer only when the login form goes away; the failing-login test page; "Update" shows it replaces a saved one |
| A page fakes sign-ins to pop PlugPass windows or save its own values | Med | Trusted gesture required; the page's own origin only; one request at a time; declines remembered; "Not now" is the default |
| The password lingers in memory | Med | Pending only up to 30 s, cleared after the offer, on tab close and lock; never in `chrome.storage` or on disk unless saved |
| Sites that sign in without a form or navigation aren't caught | Low | Test pages for single-page logins; a missed offer only means adding the login in the Saved logins window |
| A wrong password overwrites a good one via "Update" | Med | Update asks separately and names the username; the vault's `.bak` keeps the previous save |
| A page pops save windows over and over (new username each time) | Med | Checkpoint A review: after "Not now" the whole site is quiet until the helper locks, and a site gets at most 3 windows between locks (`LoginSession.MaxOffersPerSite`) |
| A failed sign-in, then leaving for another site within 30 s, is offered | Low | Accepted: the offer names the site and the username, and "Not now" is the default. Checking the new page's origin would break sign-ins that end on another site |
| Script on the site itself (XSS) guesses a password and watches whether a window opens ("same") | Low | Accepted: one guess per real click, and such script could read a filled password anyway |
| Script on the site itself offers "Update" with its own password | Low | Accepted, as in every password manager: Update is a separate, non-default click, and `.bak` keeps the previous save |

## Decisions for the owner

1. **When to offer:** *Recommended:* only when the sign-in seems to have worked (the login form goes
   away within 30 seconds). *Or:* right when the form is sent (simpler, but a mistyped password is
   offered too).
2. **Locked vault:** *Recommended:* ask "Save this login?" first, and the PIN only after you click
   **Save** (declining costs nothing, and a page can't make PlugPass ask for your PIN). *Or:* offer to
   save only when the vault is already unlocked (fewer windows, but you'll often get no offer).
3. **"Not now":** *Recommended:* not asked again for that login until the browser closes or PlugPass
   locks; nothing stored. *Or:* also a **Never for this site** button, kept in the vault (the vault's
   entries list gains a field, so readers must keep version 1 files readable).
4. **No username on the page** (a password-only page with no earlier username step): *Recommended:* the
   save window has a username box for you to fill in. *Or:* no offer.
5. **Sign-up and change-password forms** (two or more password fields): *Recommended:* no offer in
   phase 8, left for later. *Or:* offer to save the new password from them too.

**Decided 2026-11-29** (all as recommended):
1. Offer only when the sign-in seems to have worked (the login form goes away within 30 seconds).
2. Locked vault: "Save this login?" first; the PIN or passphrase window only after **Save**.
3. "Not now": not asked again for that login until the browser closes or PlugPass locks; nothing stored.
4. No username on the page: the save window has a username box.
5. Sign-up and change-password forms: no offer in phase 8.
