# Intent: check whether saved logins' websites still exist

Confirmed with the owner on 2026-12-09. Adds to [password-manager.md](password-manager.md); the vault,
filling, the Google security key and Windows sign-in stay as they are.

- **Outcome:** PlugPass tells the owner which saved logins belong to websites that look gone, so they
  can tidy those entries up. It is for tidying, not a security block.
- **User:** the owner, in the "Saved logins" window.
- **How "gone" is decided:** an HTTPS request to the saved site's address. Gone only when the domain
  doesn't exist or HTTPS fails, repeatedly, over at least about 2 weeks. A brief outage or no network
  never marks a site.
- **When:** off by default. A "Check now" button, plus an optional weekly check that runs only while
  the logins are unlocked (drive in, PIN or passphrase typed). No pop-ups.
- **Success:** gone sites show a mark with the date they started failing, and a line at the top says
  "N sites look gone"; a brief outage or no network marks nothing.
- **Constraint:** PlugPass never deletes or changes a login by itself and never sends usernames or
  passwords anywhere. Check results never put site names on disk in plain text, and any new file gets
  a version number. The key file, Windows sign-in and the Google key are untouched. The owner accepts
  that each check tells the DNS provider and the site that this PC knows the site; that's why it's off
  by default.
- **Out of scope:** spotting sites that moved to a new domain, checking whether a login still works,
  breach or password-health checks, blocking the fill for gone sites.
