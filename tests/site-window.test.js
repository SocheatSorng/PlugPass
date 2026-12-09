// Phase 11 task 5: site checks in the Saved logins window, driven through the test build's
// vault-window-site-test (the real window, off-screen). PLUGPASS_FAKE_PROBE stands in for the network
// and PLUGPASS_FAKE_NOW for the clock. A folder stands in for the drive; all data is fake. How the
// window looks is checked by screenshots (tools/ui-harness/saved-logins.ps1).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-site-window", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";
const PASS = "site window passphrase for tests";
const OPEN = `pin:${PIN}`;
const sitesPath = (root) => join(root, "PlugPass", "plugpass.ppsites");

before(() => {
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

function cli(args, lines = [], env = {}) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home, ...env },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

const at = (day) =>
  new Date(Date.UTC(2026, 11, 1, 10) + day * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");

const LOGINS = [
  ["https://alive-one.com", "ann"],
  ["https://alive-two.com", "bob"],
  ["https://gone-site.com", "cat"],
  ["https://nas.local", "dan"], // own network: never checked
];
const UP = { "alive-one.com": "up", "alive-two.com": "up", "gone-site.com": "up" };
const GONE = { ...UP, "gone-site.com": "failed" };

let drives = 0;
function drive() {
  const root = join(out, `drive${++drives}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const c = cli(["vault-create", root], [PIN, PASS]);
  assert.equal(c.code, 0, c.err);
  for (const [origin, user] of LOGINS) {
    const r = cli(["vault-add", root], [OPEN, origin, user, `secret-of-${user}`]);
    assert.equal(r.code, 0, r.err);
  }
  const probe = join(out, `answers${drives}.json`);
  return {
    root,
    probe,
    // One "Check now" from the command line on that day.
    run(day, answers) {
      writeFileSync(probe, JSON.stringify(answers));
      const r = cli(["site-check", root], [OPEN], {
        PLUGPASS_FAKE_PROBE: probe,
        PLUGPASS_FAKE_NOW: at(day),
      });
      assert.equal(r.code, 0, r.err);
    },
    // The window, after one action; its report as { key: text } plus rows { site: cell }.
    window(mode, answers = UP, env = {}) {
      writeFileSync(probe, JSON.stringify(answers));
      const r = cli(["vault-window-site-test", root], [OPEN, mode], {
        PLUGPASS_FAKE_PROBE: probe,
        PLUGPASS_FAKE_NOW: at(20),
        ...env,
      });
      assert.equal(r.code, 0, r.out + r.err);
      const report = { rows: {}, text: r.out };
      for (const line of r.out.split(/\r?\n/)) {
        const m = /^(\S+) ?(.*)$/.exec(line);
        if (!m) continue;
        if (m[1] === "row") {
          const [site, cell] = m[2].split("|");
          report.rows[site] = cell;
        } else report[m[1]] = m[2];
      }
      return report;
    },
  };
}

// A drive where gone-site.com failed on 3 days over 14 days (1, 8 and 15 Dec 2026).
function driveWithGoneSite() {
  const d = drive();
  for (const day of [0, 7, 14]) d.run(day, GONE);
  return d;
}

test("a drive never checked: weekly off, no marks, 'haven't been checked yet'", () => {
  const w = drive().window("show");
  assert.equal(w.weekly, "False");
  assert.equal(w["check-now"], "True Check now");
  assert.equal(w["site-line"], "Sites haven't been checked yet.");
  assert.equal(w["gone-line"], "-");
  assert.deepEqual(Object.values(w.rows), ["", "", "", ""]);
});

test("a site that looks gone is marked with its first failure, with the 'open it first' line", () => {
  const w = driveWithGoneSite().window("show");
  assert.equal(w.rows["gone-site.com"], "Looks gone since 1 Dec 2026");
  assert.equal(w.rows["alive-one.com"], "");
  assert.equal(w.rows["nas.local"], "Not checked");
  assert.match(w["gone-line"], /^1 site looks gone: /);
  assert.match(w["gone-line"], /Open the site to check before you delete/);
  assert.equal(w.filter, "Show only that one");
  assert.equal(w["site-line"], "Last checked 15 Dec 2026.");
  assert.equal(w.status, "4 saved logins");
});

test("'Show only those' lists just the sites that look gone, and switches back", () => {
  const w = driveWithGoneSite().window("filter");
  assert.deepEqual(Object.keys(w.rows), ["gone-site.com"]);
  assert.equal(w.status, "1 of 4 shown (sites that look gone)");
  assert.equal(w.filter, "Show all logins");
});

test("Check now in the window checks every saved site once and clears a mark when the site answers", () => {
  const d = driveWithGoneSite();
  rmSync(`${d.probe}.log`, { force: true }); // the setup runs logged too
  const w = d.window("check", UP);
  assert.equal(w.status, "Checked 3 sites (1 not checked). None look gone.");
  assert.equal(w.rows["gone-site.com"], "");
  assert.equal(w["gone-line"], "-");
  assert.equal(w["site-line"], "Last checked 21 Dec 2026.");
  assert.equal(w["check-now"], "True Check now");
  const asked = readFileSync(`${d.probe}.log`, "utf8").trim().split(/\r?\n/).sort();
  assert.deepEqual(asked, ["alive-one.com", "alive-two.com", "gone-site.com"]);
});

test("Check now while offline marks nothing and says so", () => {
  const d = driveWithGoneSite();
  const offline = {
    "alive-one.com": "unknown",
    "alive-two.com": "unknown",
    "gone-site.com": "unknown",
  };
  const w = d.window("check", offline);
  assert.equal(w.status, "Couldn't reach the internet, so nothing was marked. Try again later.");
  assert.match(w["site-line"], /^The last check couldn't reach the internet \(21 Dec 2026\)/);
  assert.equal(w.rows["gone-site.com"], "Looks gone since 1 Dec 2026");
});

test("Windows locking during Check now closes the window, forgets the key and keeps nothing", () => {
  const d = driveWithGoneSite();
  const beforeLock = readFileSync(sitesPath(d.root));
  const r = cli(["vault-window-site-test", d.root], [OPEN, "lock"], {
    PLUGPASS_FAKE_PROBE: (writeFileSync(d.probe, JSON.stringify(UP)), d.probe),
    PLUGPASS_FAKE_PROBE_DELAY_MS: "1000",
    PLUGPASS_FAKE_NOW: at(20),
  });
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(
    r.out.trim().split(/\r?\n/).join(" "),
    "checking True vault-locked True windows-left 0",
  );
  assert.deepEqual(readFileSync(sitesPath(d.root)), beforeLock, "the check file is unchanged");
});

test("a check file from a newer PlugPass: the window says so, can't check, and leaves it alone", () => {
  const d = driveWithGoneSite();
  const buf = readFileSync(sitesPath(d.root));
  buf[8] = 2;
  writeFileSync(sitesPath(d.root), buf);
  const w = d.window("show");
  assert.match(w["site-line"], /set up by a newer PlugPass/);
  assert.equal(w["check-now"], "False Check now");
  assert.equal(w.weekly, "False");
  assert.deepEqual(readFileSync(sitesPath(d.root)), buf);
});

test("the window uses the same site-check code as the weekly check (no second copy)", () => {
  const src = readFileSync(
    fileURLToPath(new URL("../host/src/SavedLoginsForm.cs", import.meta.url)),
    "utf8",
  );
  for (const call of [
    "SiteCheck.Run(",
    "SiteCheck.SetWeekly(",
    "SiteStore.Load(",
    "SiteCheck.GoneSince(",
  ]) {
    assert.ok(src.includes(call), call);
  }
  assert.ok(!/HttpWebRequest|DnsQuery|Dns\.Get/.test(src), "no network code in the window");
});

test("the real build has no vault-window-site-test", () => {
  assert.ok(existsSync(realExe));
  const r = spawnSync(realExe, ["vault-window-site-test", out], { input: "x\r\n", timeout: 60000 });
  assert.equal(r.status, 2);
});
