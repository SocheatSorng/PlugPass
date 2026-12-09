# Spec delta: site checks for saved logins (phase 11)

Status: approved 2026-12-09 (both open questions as recommended); implemented and released in
1.1.0 (summary in [spec.md](spec.md) section 4). Plan: [phase11-plan.md](phase11-plan.md).

Agreed intent: [intent/site-checks.md](intent/site-checks.md). Builds on [spec.md](spec.md) section 3,
"Passwords for any website" (phases 6–10, released as 1.0.0). Everything not changed here is
inherited from `spec.md`, including its Boundaries.

## Objective

Saved logins pile up for sites that have shut down or whose domain lapsed. PlugPass checks, when the
owner turns it on, whether each saved site still answers over HTTPS, and marks the ones that look gone
in the "Saved logins" window so the owner can delete them. PlugPass itself never deletes or changes a
login.

## Current behaviour

- The helper app never contacts websites; the only network traffic is the browser's own.
- The "Saved logins" window lists, searches, adds, edits and deletes entries
  (`id, origin, username, password, created, updated`) in `plugpass.ppvault` (format v1, entries v1).
- While unlocked, the long-running native host keeps the vault key V in memory and drops it on unplug,
  lock, sign-out or browser close.

## New behaviour

### Settings and triggers

- **Off by default.** In the "Saved logins" window: a "Check now" button, and a checkbox "Check every
  week while unlocked". Both explain in one line what a check sends (see Privacy).
- "Check now" works whether or not the weekly check is on.
- **Weekly:** the running helper, while the vault is unlocked, starts a run when the last valid run is
  7 or more days old. It looks at this when the vault unlocks and then every hour. No window, no
  notification. A run stops at once (recording nothing for sites not yet checked) when the vault
  locks.
- The setting lives on the drive, in the check file below, so it follows the vault from PC to PC.

### What is checked

- One request per **distinct host** among the entries (several accounts on one site share one check).
- Only `https://` origins whose host is a public DNS name. These are **skipped** and shown as "not
  checked": IP addresses, `localhost`, single-label names, `.local`, `.lan`, `.home.arpa`, `.internal`
  and other non-public suffixes. A router at `https://192.168.1.1` is never called gone.
- The request: `HEAD https://<host>[:port]/`, 10-second timeout, up to 4 at a time, through the
  system proxy. It never follows redirects, sends no cookies, credentials, Referer or body, and reads
  no response body. The User-Agent is a fixed string with no version and no user data.

### Result of one site in one run

| Result | Meaning |
|---|---|
| **up** | Any HTTP response, any status code (200, 301, 403, 404, 500…). The server exists. |
| **failed** | DNS says the name doesn't exist (NXDOMAIN), the connection is refused or times out, or TLS fails (handshake or certificate). |
| **unknown** | Anything else: proxy error, no network, cancelled. Counts as neither up nor failed. |

A **run** is valid only if at least one site came back **up** and no more than half the checked sites
came back **failed**. Otherwise (offline, captive portal, broken proxy) the run records nothing except
"last attempt". Only one valid run per calendar day counts, so pressing "Check now" three times
doesn't speed up the 2-week rule.

### "Looks gone" rule (per host)

A host **looks gone** when all of these are true:

- it failed in at least **3** valid runs on different days,
- the first of those failures is at least **14 days** before the latest,
- it has had no **up** result since that first failure.

Any **up** result clears the host's failure history. Editing an entry's origin starts that entry's host
fresh. Deleting the last entry for a host drops its history.

### What the owner sees

- In the "Saved logins" list, a "Site" column: blank (up or never checked), "not checked" (skipped
  host), or **"Looks gone since 3 Dec 2026"** (date of the first failure).
- A line above the list when one or more sites look gone: "2 sites look gone. They didn't answer for 2
  weeks or more. Delete the logins you no longer need." The line comes with a filter to show only
  those.
- Under the buttons: "Last checked 9 Dec 2026" or "Last check couldn't reach the internet".
- Filling, saving and the extension behave exactly as before. A "gone" mark never blocks a fill.

### Storage: `plugpass.ppsites` (new file, format v1)

Next to `plugpass.ppvault` on the drive. It's a separate file so the vault format (v1) doesn't change
and older PlugPass versions still open the vault untouched.

- Encrypt-then-MAC like the vault: `"PPSITES1"` magic, version byte = 1, the vault's `vaultId`, IV,
  AES-256-CBC, HMAC-SHA256. Keys are HMAC-SHA256(V, "PlugPass site checks v1 enc" / "… mac"), so no new
  secret is needed and the file is unreadable without unlocking the vault.
- JSON inside: `{ "version": 1, "weekly": bool, "lastValidRun": UTC, "lastAttempt": UTC,
  "lastAttemptValid": bool, "hosts": { "<host>": { "firstFail": UTC, "failDays": [UTC date…] } } }`.
  It holds host names only (no usernames, passwords or entry IDs). `failDays` is capped at 30.
- Written atomically (temp file, flush, rename). It's only written after a valid run or a settings
  change, so the drive gets a write about once a week at most.
- **Missing, damaged, wrong `vaultId`, or a newer version:** treated as "off, no history". A newer
  version is never overwritten, and the window shows "Site checks were set up by a newer PlugPass"
  instead of the controls. Nothing else in PlugPass depends on this file.
- Backup and restore don't include it; a restored vault starts with checks off.

### Privacy

- The one-line note next to the controls: "Each check asks your DNS provider and each saved site
  whether the site exists. It never sends your usernames or passwords."
- Nothing about the check (hosts, results) is logged in plain text or written outside the encrypted
  file.

## Testing strategy

- **Rule logic** (pure C#, driven by `tests\test_*.ps1` through a test-build command): up / failed /
  unknown classification, valid-run rule, one run per day, 3 failures over 14 days, an up result
  clears history, an edited origin starts fresh, skipped hosts.
- **Network probe, test build only (`#if TESTHOOKS`):** a fake probe table (host → result) and a fake
  clock, so the 2-week rule is tested in seconds without network. Also a local HTTPS listener on
  `127.0.0.1`, allowed only in the test build, to prove the real request sends HEAD, follows no redirect
  and sends no cookie, Referer or body, and that 404/500 count as **up**.
- **File:** round trip; damaged, truncated, wrong `vaultId`, newer-version and missing files; a pulled
  drive mid-write leaves either the old or the new file; the vault file is byte-identical before and
  after a run.
- **Safety sweep:** no request or file ever contains a username, password or entry ID (fake vault with
  marker strings). The extension manifest is unchanged (`tests/extension.test.js`).
- **Docs drift:** the user guide's new section matches the window's labels.
- **UI:** the "Saved logins" window with the new column, line and controls goes through the
  `winforms-ui-designer` agent (fake data, normal and large scale).
- **Owner's real test:** turn the checks on with one real vault and run "Check now". Read-only
  verification by Claude. No test ever uses the owner's real vault or makes real network requests.

## Success criteria

- With checks off (the default), PlugPass makes no network request. Proven by a test using the fake
  probe, which records calls.
- A fake host that fails in 3 valid runs over 14+ days shows "Looks gone since <first failure>". One
  that fails for 13 days, or 2 runs, or then answers once, shows nothing.
- An offline run (everything fails or unknown) marks nothing and shows "couldn't reach the internet".
- `https://192.168.1.1` and `https://router.local` entries show "not checked" and are never requested.
- No login is ever deleted or changed by a check; `plugpass.ppvault` is unchanged by a run.
- A drive from 1.0.0 (no `plugpass.ppsites`) opens and works as before; 1.0.0 opening a drive used with
  this version still opens the vault.
- Lint, build and all tests pass; CI green; `/security-review` (new networking) has no open must-fix
  items.

## Boundaries (deltas)

- **Always:** checks are off until the owner turns them on; tests use the fake probe or the
  `127.0.0.1` listener (test build only).
- **Ask first:** any request other than one HEAD per host; sending anything besides the host; adding
  the check file to backups.
- **Never:** delete, edit or hide a login because of a check; block a fill; follow redirects; send
  cookies or credentials; write host names in plain text; make real network requests in tests.

## Out of scope (deferred)

- Spotting that a site moved to a new domain (redirect target): would need following redirects.
- Checking that the saved login still works, breach lists, password health: different features.
- Blocking or warning at fill time for gone sites: the owner chose tidying only.
- Notifications or tray pop-ups for gone sites.

## Open questions

Decided 2026-12-09, both as recommended: the setting and history are per drive (in
`plugpass.ppsites`), and the weekly run lives in the long-running native host.

1. ~~**Setting per drive or per PC?**~~ Recommended: per drive (in `plugpass.ppsites`), so the 2-week
   history and the choice follow the vault. The alternative is per PC (`%LOCALAPPDATA%`, DPAPI), which
   suits you if you'd rather not run checks from some PCs or networks (e.g. a work PC). The cost is
   that each PC keeps its own history.
2. ~~**Where does the weekly run live?**~~ Recommended: in the long-running native host (it already holds
   V while unlocked). That means the weekly check only happens while Chrome/Edge is open with the
   extension. The alternative is a Windows scheduled task, which would need V without the browser and
   is out of line with "nothing unlocked is written to disk".
