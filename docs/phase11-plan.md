# Phase 11 plan: site checks for saved logins

Status: tasks 1-3 done 2026-12-09 (the owner said to do all tasks at once; decision 1 not yet answered,
so no real network request has been made). Next: checkpoint A.

**As built, task 1:** the local test listener is plain http (`PLUGPASS_PROBE_LOCAL`), not a self-signed
https one: a test certificate would mean a private key in the repo or the Windows certificate store.
TLS failures are covered by the classification table (`site-classify`), which feeds the probe's
`WebExceptionStatus` mapping directly.
Spec: [spec-site-checks.md](spec-site-checks.md). Intent: [intent/site-checks.md](intent/site-checks.md).
Builds on phase 7 (vault, Saved logins window) and phase 6 (long-running helper, `LoginSession`),
which stay as they are.

## What this phase delivers

In the **Saved logins** window: a **Check now** button, a **Check every week while unlocked** box (off
by default), a **Site** column ("Looks gone since 3 Dec 2026" / "not checked"), a "N sites look gone"
line with a filter, and "Last checked ..." under the buttons. The running helper does the weekly check
while the vault is unlocked. Nothing is ever deleted or changed by a check, and filling is unchanged.

**Riskiest first:** telling "this domain is gone" apart from "this PC is offline / behind a proxy /
on a captive portal". If the helper can't tell, it will mark live sites as gone. On .NET Framework,
`HttpWebRequest` reports `NameResolutionFailure` both for a domain that doesn't exist and for a DNS
server that can't be reached. Task 1 proves the classification on its own, with a DNS answer read
directly (`DnsQuery_W`: `DNS_ERROR_RCODE_NAME_ERROR` 9003 = no such name, versus a timeout or server
failure). It also checks TLS 1.2/1.3 and the proxy path before any file or window is built. Stop and
report if it doesn't hold up.

## Design

**`SiteProbe`** (`host/src/SiteCheck.cs`, new): `Result Probe(string host, int port)` → `Up`, `Failed`
or `Unknown`, with a reason kept only in memory.
- DNS first, with `DnsQuery_W` (A and AAAA, wire-only, no cache). An NXDOMAIN answer on both counts as
  `Failed` ("no such name"). A timeout, `SERVFAIL` or no DNS server counts as `Unknown`.
- Then `HEAD https://host[:port]/`: `AllowAutoRedirect = false`, no `CookieContainer`, no
  credentials (`UseDefaultCredentials = false`, `PreAuthenticate = false`), no Referer, a 10 s
  timeout, `KeepAlive = false`, and a fixed User-Agent `PlugPass-SiteCheck` with no version. Any HTTP
  status counts as `Up`. `ConnectFailure`, `Timeout` or `TrustFailure`/`SecureChannelFailure` count
  as `Failed`. Everything else counts as `Unknown`.
- **Behind a proxy** (`WebRequest.DefaultWebProxy` isn't bypassed for the host): the proxy does the
  DNS and the connect, so only an HTTP answer from the site counts. A proxy error (CONNECT refused,
  502/504 from the proxy) counts as `Unknown`. Behind a proxy a site can only become gone through
  NXDOMAIN, and is never falsely marked.
- TLS: `ServicePointManager.SecurityProtocol` left to the system default (TLS 1.2/1.3 on Windows 10);
  task 1 checks the bundled runtime does this, else sets Tls12 explicitly.
- Host filter (`SiteCheck.IsCheckable`): `https` only; skips IP literals, `localhost`, single-label
  names, `.local`, `.lan`, `.home.arpa`, `.internal`, `.localhost`, `.test`, `.invalid`, `.example`,
  `.corp`, `.home`.

**`SiteCheck`** (same file): the rules from the spec, as pure functions over a `SiteState` and a
clock: valid-run rule (≥1 up, ≤ half failed), one counted run per UTC day, looks-gone rule (3 failed
days, first ≥14 days before the latest, no up since), any up clears, hosts no longer in the vault
dropped. A run takes the distinct hosts from the vault, probes them 4 at a time, and stops when
cancelled (vault locked). Probes made before a cancel are thrown away.

**`plugpass.ppsites` v1** (`host/src/SiteStore.cs`, new), as in the spec. Keys come from
`Vault.DeriveKey(label)`, a new method that returns HMAC-SHA256(V, label) so V itself never leaves
`Vault`. Writes go through the same temp-file / flush / rename helper as the vault, under the existing
`KeyLock`, re-reading the file just before writing. The native host and the Saved logins window
(separate processes) then never lose each other's results: settings take the latest write, and
history merges per host by the later `lastValidRun`. Missing / damaged / foreign `vaultId` → "off, no
history", never an error dialog. A newer version → read-only, controls replaced by a one-line note.

**Weekly run** in `LoginSession`: after an unlock, and then hourly on the existing watch timer, if
`weekly` and `lastValidRun` is 7 or more days old, a background thread runs one check. `Lock()`
cancels it. The native host never shows a window for it.

**Window:** `SavedLoginsForm` gets the controls, column, line and filter. "Check now" runs on a
background thread with a progress line ("Checking 12 of 40 sites...") and a Cancel. Closing the
window or locking cancels it.

**Test hooks** (`#if TESTHOOKS`, test build only):
- `PLUGPASS_FAKE_PROBE=<json file>`: host → `up` / `failed` / `unknown`, and records every probe
  to `tests/out`. With it set, no real DNS or HTTP happens.
- `PLUGPASS_FAKE_NOW=<UTC>`: the clock for the rules.
- `PLUGPASS_PROBE_LOCAL=<port>`: lets the real `HttpProbe` request `https://127.0.0.1:<port>` (a
  self-signed test listener trusted only for that run), so the real request's headers can be checked.
- `site-check <root>` (PIN on stdin, like `vault-add`): runs one check and prints the results as
  JSON with hosts only. `site-state <root>`: prints the decrypted check file.
- `tests/passphrase.test.js`-style check that the real build has none of these.

## Tasks

Each task: tests first, then code; lint, build and tests after each; one commit per task.

### Task 1: the probe (the risky one)
`SiteProbe` + host filter, and a test-build `site-probe <host>` command.
- Accept:
  - Against the local test listener: the request is `HEAD /`, has no Cookie, Authorization or Referer
    header and the fixed User-Agent, doesn't follow a 301, and 200/301/404/500 all count as `Up`. A
    self-signed certificate counts as `Failed` (TLS), a closed port as `Failed`, and a listener that
    never answers as `Failed` after 10 s.
  - The DNS classification is unit-tested by feeding `DnsQuery_W` result codes to the classifier:
    9003 → no such name, 1460/9002/no server → `Unknown`.
  - The host filter is tested with a table: `192.168.1.1`, `[::1]`, `router.local`, `nas`,
    `printer.home.arpa` → skipped; `github.com`, `a.b.co.uk:8443` → checked.
  - **One manual smoke run by Claude**, and only with your OK (decision 1): `site-probe` on
    `example.com` (up) and on a name under `.invalid` (no such name), so the real DNS path has run
    once. No owner data is involved.
- Files: `host/src/SiteCheck.cs`, `host/src/Program.cs`, `tests/site-probe.test.js`,
  `tests/fixtures/tls/` (test-only self-signed cert made by the test at run time, not committed). Size: M.

### Task 2: the rules
`SiteCheck` pure logic with the fake clock and fake probe.
- Accept (table tests): 3 failed days over 14 days → gone with the first date; 13 days or 2 days →
  not gone; one up in between → history cleared; an all-fail or all-unknown run → nothing recorded,
  "couldn't reach"; three "Check now" runs on one day count once; hosts shared by two accounts
  probed once; an origin edit starts fresh; a removed host's history dropped; with checks off, no probe
  is made.
- Files: `host/src/SiteCheck.cs`, `tests/site-check.test.js`. Size: S.

### Task 3: the check file
`SiteStore` + `Vault.DeriveKey`, the `site-check` / `site-state` test commands.
- Accept: round trip; Node decrypts a file the helper wrote from the spec (independent check of the
  format); flipped bit / truncated / wrong `vaultId` / missing → off, no history, the file left alone;
  version 2 → never overwritten; a pulled-drive cut write leaves old or new (phase 7's cut-write
  hook); `plugpass.ppvault` byte-identical after a run; the file contains no username, password or
  entry ID (marker strings in the fake vault, searched in the plaintext); two writers (native host +
  window) don't lose each other's results.
- Files: `host/src/SiteStore.cs`, `host/src/Vault.cs`, `host/src/Program.cs`, `tests/site-store.test.js`.
  Size: M.

### Checkpoint A
Lint, build, all tests. Security review (security-auditor agent) of the probe, host filter, file format
and test hooks; fix must-fix items with tests.

### Task 4: the weekly run in the helper
`LoginSession` starts a due run after unlock and hourly; `Lock()` cancels it.
- Accept (fake probe and clock, driven over the native messaging port as `tests/logins.test.js`
  does): weekly off → no probe ever; weekly on and 8 days since the last run → one run after unlock;
  6 days → none; lock during a run → it stops, and nothing from that run is written; fills still answer
  during a run (no blocking).
- Files: `host/src/LoginSession.cs`, `host/src/SiteCheck.cs`, `tests/site-weekly.test.js`. Size: S.

### Task 5: the Saved logins window
Controls, Site column, "N sites look gone" line and filter, "Check now" with progress and Cancel,
"Last checked", and the newer-version note.
- Accept: the window calls the same `SiteCheck`/`SiteStore` as the tests (no second copy); UI pass
  with the winforms-ui-designer agent on `tools/ui-harness/` with fake data (none gone / 2 gone / all
  not checked / newer version; normal and 150 % scale; light only, like the other windows).
- Files: `host/src/SavedLoginsForm.cs`, `tools/ui-harness/saved-logins.ps1` (fake check data),
  `tests/saved-logins.test.js`. Size: M.

### Checkpoint B: ready for the owner's test
Lint, build, all tests; `/security-review` of the branch (new networking); user guide section "Site
checks" + README line, kept honest by `tests/docs.test.js`; `docs/phase11-manual-test.md`.

### Task 6: owner's real test (you, with my steps)
Turn the checks on with your real drive, press **Check now**, and see "Last checked" with nothing
marked (your sites are alive). Optionally add a throwaway login for `https://plugpass-gone-test.invalid`
(it gets "not checked", since `.invalid` is filtered) or for a domain you know is dead. Then leave the
weekly check on. I verify read-only (that the vault file's hash is unchanged, and that the check
file exists).

### Task 7: release
Version bump (helper only; the extension doesn't change), release zip, fold the spec delta into
`spec.md` and mark it implemented.

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| A live site is marked gone (bad network, DNS outage, captive portal) | High | NXDOMAIN read from DNS directly; valid-run rule (≥1 up, ≤ half failed); 3 failed days over ≥14 days; any up clears; proxy errors are `Unknown` |
| A check leaks more than the host | High | HEAD only, no cookies, credentials, Referer or redirects; the local listener test inspects the actual request; safety sweep with marker strings |
| A check blocks or slows filling | Med | Background thread, 4 at a time, 10 s timeouts; fills tested during a run |
| A check file damages or confuses the vault | Med | Separate file; vault byte-identical test; any problem → "off, no history" |
| Two processes overwrite each other's results | Low | `KeyLock` + re-read-and-merge before writing; tested |
| Sites behind a proxy can never be marked gone (except NXDOMAIN) | Low | Accepted: missed marks are better than false ones; the user guide says so |
| Old PlugPass (1.0.0) on another PC | Low | It ignores the new file; the vault format is unchanged |

## Checkpoint B review (2026-12-09)

`/security-review` of the whole branch (tasks 1-5): no findings at the reporting bar. Noted, not fixed:
a hostile domain could switch its DNS answer to a LAN address between the address check and the
request (a race, and the request is a bare HEAD with nothing sent and nothing read back); closing it
fully would mean connecting to the checked address ourselves. A file edited on the drive can make site
checks stop (a newer version byte), which is a nuisance, not a leak.

## Task 6, first real check (2026-12-09): TLS bug found and fixed

The owner's first real "Check now" said it couldn't reach the internet. Cause: `build.ps1`'s csc
makes an exe without a target-framework attribute, so .NET runs in its old mode, where
`SecurityProtocolType.SystemDefault` (set at checkpoint A) is not valid: every https request failed
before the handshake, every site was unknown, and the run counted as offline. Fix: TLS 1.2 and 1.3 by
name. Test: `site-probe.test.js` now does a real TLS handshake against a local listener with a
throwaway self-signed certificate (made by openssl at test time, never committed): rejected = failed,
where the bug gave unknown.

## Changelog entry for task 7 (release)

Added at release, because `tests/release.test.js` needs the top heading to be the released version:

- **Site checks:** Saved logins can mark the logins whose website seems to be gone (no answer on 3
  days over at least 2 weeks), so you can tidy them up. Off until you turn it on: "Check now", or a
  weekly check while your logins are unlocked. It sends one DNS lookup and one request per site, never
  usernames or passwords, never contacts sites on your own network, and never deletes a login. The
  setting and history are kept encrypted on the drive in `plugpass.ppsites`; the vault's format is
  unchanged.

## Checkpoint A review (2026-12-09)

Security review (security-auditor agent): no must-fix. All should-fix items and nits fixed, with tests
unless noted:
- **A live site could look gone** behind a blocking resolver (0.0.0.0 / 127.0.0.1 answers), or through a
  name that points into the LAN. The probe now resolves the name and checks every address: a sinkhole,
  private, loopback, link-local, CGNAT, multicast or reserved address gives `Unknown` and no request at
  all, so it's never probed and never gone. Behind a proxy, a local DNS failure is `Unknown`.
  **Left as is:** a filtering resolver that answers "no such name" for a live site, or someone on the
  network blocking a few chosen sites, can still mark a site gone after 2 weeks. The mark is only a
  hint: the window says to open the site before deleting, and nothing is ever deleted for the owner.
- Ports below 1024 other than 443 are not checked (some other service, not a website).
- An exception in a probe or in the progress callback can no longer end the helper (it is also the
  browser's native host): that site counts as `Unknown`.
- The check file refuses keys a concurrent Lock() zeroed (write and read); `Vault.SiteKeys` and
  `Vault.Lock` now share a lock, so no half-cleared key is ever used.
- TLS: `SecurityProtocol` set to the system default (Windows picks TLS 1.2/1.3), not a forced flag set.
  **Not yet proven on a real https site** (decision 1).
- A state too large for the JSON limit returns "too many sites" instead of crashing; the file is read
  through one size-capped handle; the reserved header bytes must be 0; the "newer PlugPass" notice says
  that deleting `plugpass.ppsites` starts site checks again.
- A passphrase change that can't rewrite the check file (drive pulled) leaves it unreadable: site checks
  then start again "off, no history". The user guide says so.

## Decisions for the owner

1. **One real network smoke test in task 1.** *Recommended:* yes. Claude runs the test-build
   `site-probe` once on `example.com` and on a `.invalid` name, from this PC, so the real DNS and TLS
   path has run once before you test. *Or:* no real requests from Claude at all. The first real run
   is then your own **Check now** in task 6.
2. **Branch and tracking.** *Recommended:* add a Linear issue "Phase 11: site checks for saved logins"
   to the PlugPass project (and a PhaseBoard task), and rename this branch after the issue
   (`pht-NN-site-checks`) so the PR links and closes it. *Or:* keep the current branch name and track
   the work only in this plan.
