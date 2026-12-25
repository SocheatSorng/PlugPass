// Site checks, phase 11 tasks 2 and 3 (docs/phase11-plan.md): the "looks gone" rules and the
// encrypted check file plugpass.ppsites v1. The network and the clock are fakes (test build only:
// PLUGPASS_FAKE_PROBE answers per host and logs what was asked; PLUGPASS_FAKE_NOW is the clock), so
// two weeks pass in seconds and no real request is ever made. Node reads and writes the check file
// itself from the format in docs/spec-site-checks.md. Drives, PINs and logins are fake.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-sites", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";
const PASS = "site check passphrase for tests";

const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const vaultPath = (root) => join(root, "PlugPass", "plugpass.ppvault");
const sitesPath = (root) => join(root, "PlugPass", "plugpass.ppsites");
const vk = (v) => `v:${v.toString("hex")}`;

function cli(args, lines = [], env = {}) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home, ...env },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

// V from wrap A, the way tests/vault.test.js does it.
function vaultKey(root) {
  const buf = readFileSync(vaultPath(root));
  const base = pbkdf2Sync(
    Buffer.from(PASS, "utf8"),
    buf.subarray(32, 48),
    buf.readInt32LE(28),
    32,
    "sha256",
  );
  const enc = hmac(base, "PlugPass vault wrap enc v1");
  const wrap = buf.subarray(48, 144);
  const d = createDecipheriv("aes-256-cbc", enc, wrap.subarray(0, 16));
  return Buffer.concat([d.update(wrap.subarray(16, 64)), d.final()]);
}

// The vault's ID, from inside the vault (Node decrypts it).
function vaultId(root, v) {
  const buf = readFileSync(vaultPath(root));
  const d = createDecipheriv(
    "aes-256-cbc",
    hmac(v, "PlugPass vault enc v1"),
    buf.subarray(240, 256),
  );
  const plain = Buffer.concat([d.update(buf.subarray(256, buf.length - 32)), d.final()]);
  return JSON.parse(plain.toString("utf8")).vaultId;
}

let driveCount = 0;
// A fake drive with a vault and these logins; returns { root, v, probe, log, run(day, answers) }.
function drive(logins) {
  const root = join(out, `drive${++driveCount}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const c = cli(["vault-create", root], [PIN, PASS]);
  assert.equal(c.code, 0, c.err);
  const v = vaultKey(root);
  for (const [origin, user] of logins) {
    const r = cli(["vault-add", root], [vk(v), origin, user, `secret-of-${user}`]);
    assert.equal(r.code, 0, r.err);
  }
  const probe = join(root, "..", `answers${driveCount}.json`);
  const log = `${probe}.log`;
  const d = {
    root,
    v,
    probe,
    log,
    // One "Check now" on that day (2026-12-01 + day), the fake network answering as given.
    run(day, answers, env = {}) {
      writeFileSync(probe, JSON.stringify(answers));
      const r = cli(["site-check", root], [vk(v)], {
        PLUGPASS_FAKE_PROBE: probe,
        PLUGPASS_FAKE_NOW: at(day),
        ...env,
      });
      assert.equal(r.code, 0, r.err);
      return JSON.parse(r.out);
    },
    state(day = 0) {
      const r = cli(["site-state", root], [vk(v)], { PLUGPASS_FAKE_NOW: at(day) });
      assert.equal(r.code, 0, r.err);
      return JSON.parse(r.out);
    },
    asked() {
      return existsSync(log) ? readFileSync(log, "utf8").trim().split(/\r?\n/).filter(Boolean) : [];
    },
  };
  return d;
}

const at = (day, hour = 10) => {
  const t = new Date(Date.UTC(2026, 11, 1, hour) + day * 86400000);
  return t.toISOString().replace(/\.\d{3}Z$/, "Z");
};

const LOGINS = [
  ["https://alive-one.com", "ann"],
  ["https://alive-two.com", "bob"],
  ["https://gone-site.com", "cat"],
];
const UP = { "alive-one.com": "up", "alive-two.com": "up" };
const GONE = { ...UP, "gone-site.com": "failed" };

// Node's own reading of plugpass.ppsites: header, MAC, then decrypt.
function nodeReadSites(buf, v) {
  assert.equal(buf.subarray(0, 8).toString("ascii"), "PPSITES1");
  assert.equal(buf[8], 1);
  assert.deepEqual([...buf.subarray(9, 12)], [0, 0, 0]);
  const mac = hmac(v, "PlugPass site checks mac v1");
  assert.deepEqual(
    hmac(mac, buf.subarray(0, buf.length - 32)),
    buf.subarray(buf.length - 32),
    "MAC",
  );
  const enc = hmac(v, "PlugPass site checks enc v1");
  const d = createDecipheriv("aes-256-cbc", enc, buf.subarray(28, 44));
  return {
    vaultId: buf.subarray(12, 28).toString("hex"),
    doc: JSON.parse(
      Buffer.concat([d.update(buf.subarray(44, buf.length - 32)), d.final()]).toString("utf8"),
    ),
  };
}

function nodeWriteSites(root, v, id, doc, version = 1) {
  const h = Buffer.alloc(28);
  h.write("PPSITES1", 0, "ascii");
  h[8] = version;
  Buffer.from(id, "hex").copy(h, 12);
  const iv = randomBytes(16);
  const c = createCipheriv("aes-256-cbc", hmac(v, "PlugPass site checks enc v1"), iv);
  const body = Buffer.concat([
    h,
    iv,
    c.update(Buffer.from(JSON.stringify(doc), "utf8")),
    c.final(),
  ]);
  const file = Buffer.concat([body, hmac(hmac(v, "PlugPass site checks mac v1"), body)]);
  writeFileSync(sitesPath(root), file);
  return file;
}

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

// ---- Task 2: the rules ----

test("a site failing on 3 days over 14 days looks gone, dated from its first failure", () => {
  const d = drive(LOGINS);
  assert.deepEqual(d.run(0, GONE).gone, {});
  assert.deepEqual(d.run(7, GONE).gone, {});
  const r = d.run(14, GONE);
  assert.deepEqual(r.gone, { "gone-site.com": at(0) });
  assert.equal(r.run.valid, true);
  assert.deepEqual(r.hosts["gone-site.com"].failDays, ["2026-12-01", "2026-12-08", "2026-12-15"]);
});

test("13 days, or only 2 failed days, is not enough", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  d.run(6, GONE);
  assert.deepEqual(d.run(13, GONE).gone, {}, "3 days over 13 days");
  assert.deepEqual(d.run(14, GONE).gone, { "gone-site.com": at(0) }, "the 14th day makes it");

  const e = drive(LOGINS);
  e.run(0, GONE);
  assert.deepEqual(e.run(20, GONE).gone, {}, "2 days over 20 days");
});

test("one answer clears the history", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  d.run(7, GONE);
  d.run(9, UP); // gone-site.com unknown this time: keeps its history
  assert.equal(d.state(9).hosts["gone-site.com"].failDays.length, 2);
  d.run(10, { ...UP, "gone-site.com": "up" });
  assert.equal(d.state(10).hosts["gone-site.com"], undefined);
  d.run(14, GONE);
  assert.deepEqual(d.run(21, GONE).gone, {}, "the streak started again on day 14");
});

test("an offline run (nothing answers) or a mostly failing run records nothing", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  const offline = d.run(5, {}); // all unknown
  assert.equal(offline.run.valid, false);
  assert.equal(offline.lastAttemptValid, false);
  assert.equal(offline.lastValidRun, at(0));
  const allFail = d.run(6, {
    "alive-one.com": "failed",
    "alive-two.com": "failed",
    "gone-site.com": "failed",
  });
  assert.equal(allFail.run.valid, false);
  const mostly = d.run(7, {
    "alive-one.com": "up",
    "alive-two.com": "failed",
    "gone-site.com": "failed",
  });
  assert.equal(mostly.run.valid, false, "2 of 3 failed: more than half");
  assert.deepEqual(d.state(7).hosts["gone-site.com"].failDays, ["2026-12-01"]);
  assert.equal(d.state(7).hosts["alive-two.com"], undefined);
});

test("several checks on one day count once", () => {
  const d = drive(LOGINS);
  for (let h = 8; h < 20; h += 4) {
    writeFileSync(d.probe, JSON.stringify(GONE));
    const r = cli(["site-check", d.root], [vk(d.v)], {
      PLUGPASS_FAKE_PROBE: d.probe,
      PLUGPASS_FAKE_NOW: at(0, h),
    });
    assert.equal(r.code, 0, r.err);
  }
  assert.deepEqual(d.state().hosts["gone-site.com"].failDays, ["2026-12-01"]);
});

test("one probe per site; local and private sites are never probed", () => {
  const d = drive([
    ["https://github.com", "work"],
    ["https://github.com", "home"],
    ["https://192.168.1.1", "admin"],
    ["https://router.local", "admin"],
    ["https://shop.example.co.uk:8443", "me"],
  ]);
  const r = d.run(0, { "github.com": "up" });
  assert.deepEqual(d.asked().sort(), ["github.com", "shop.example.co.uk:8443"]);
  assert.equal(r.run.checked, 2);
  assert.equal(r.run.skipped, 2);
});

test("a site no longer saved is dropped from the history", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  const list = JSON.parse(cli(["vault-list", d.root], [vk(d.v)]).out).entries;
  const id = list.find((e) => e.origin === "https://gone-site.com").id;
  assert.equal(cli(["vault-delete", d.root], [vk(d.v), id]).code, 0);
  d.run(1, UP);
  assert.deepEqual(d.state(1).hosts, {});
});

test("weekly is off by default; once on it's due weekly, and retried 6 hours after an offline run", () => {
  const d = drive(LOGINS);
  assert.equal(d.state().weekly, false);
  assert.equal(d.state().due, false);
  const on = cli(["site-weekly", d.root], [vk(d.v), "on"], { PLUGPASS_FAKE_NOW: at(0) });
  assert.equal(on.code, 0, on.err);
  assert.equal(JSON.parse(on.out).weekly, true);
  assert.equal(d.state().due, true, "never run yet");
  d.run(0, UP);
  assert.equal(d.state(6).due, false);
  assert.equal(d.state(7).due, true);
  d.run(7, {}); // offline
  assert.equal(d.state(7).due, false);
  const later = cli(["site-state", d.root], [vk(d.v)], { PLUGPASS_FAKE_NOW: at(7, 16) });
  assert.equal(JSON.parse(later.out).due, true);
  const off = cli(["site-weekly", d.root], [vk(d.v), "off"]);
  assert.equal(JSON.parse(off.out).weekly, false);
  assert.equal(d.state(30).due, false);
});

test("a probe that throws counts as unknown and never ends the helper", () => {
  const d = drive(LOGINS);
  const r = d.run(0, { ...UP, "gone-site.com": "throw" });
  assert.equal(r.run.results["gone-site.com"], "unknown");
  assert.equal(r.run.valid, true);
});

test("a check file with nonzero reserved bytes is damaged", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  const buf = readFileSync(sitesPath(d.root));
  const { doc } = nodeReadSites(buf, d.v);
  const bad = nodeWriteSites(d.root, d.v, vaultId(d.root, d.v), doc);
  bad[10] = 1; // reserved, inside the MAC: re-MAC so only the reserved byte is wrong
  const body = bad.subarray(0, bad.length - 32);
  hmac(hmac(d.v, "PlugPass site checks mac v1"), body).copy(bad, bad.length - 32);
  writeFileSync(sitesPath(d.root), bad);
  assert.equal(d.state().status, "damaged");
});

test("a cancelled run (lock, Cancel) keeps nothing", () => {
  const d = drive(LOGINS);
  const r = d.run(0, GONE, {
    PLUGPASS_FAKE_PROBE_DELAY_MS: "1500",
    PLUGPASS_TEST_CANCEL_AFTER_MS: "300",
  });
  assert.equal(r.run.cancelled, true);
  assert.equal(existsSync(sitesPath(d.root)), false);
});

// ---- Task 3: the check file ----

test("Node reads the check file from the spec; it holds host names only", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  const buf = readFileSync(sitesPath(d.root));
  const { vaultId: id, doc } = nodeReadSites(buf, d.v);
  assert.equal(id, vaultId(d.root, d.v));
  assert.deepEqual(Object.keys(doc).sort(), [
    "hosts",
    "lastAttempt",
    "lastAttemptValid",
    "lastValidRun",
    "version",
    "weekly",
  ]);
  assert.equal(doc.version, 1);
  assert.deepEqual(Object.keys(doc.hosts), ["gone-site.com"]);
  const plain = JSON.stringify(doc);
  const ids = JSON.parse(cli(["vault-list", d.root], [vk(d.v)]).out).entries.map((e) => e.id);
  for (const secret of ["ann", "bob", "cat", "secret-of-", ...ids]) {
    assert.ok(!plain.includes(secret), `${secret} in the check file`);
    assert.ok(!buf.includes(Buffer.from(secret)), `${secret} in the raw file`);
  }
  assert.ok(!buf.includes(Buffer.from("gone-site")), "a host name in plain text");
});

test("the helper reads a check file Node wrote", () => {
  const d = drive(LOGINS);
  nodeWriteSites(d.root, d.v, vaultId(d.root, d.v), {
    version: 1,
    weekly: true,
    lastValidRun: at(14),
    lastAttempt: at(14),
    lastAttemptValid: true,
    hosts: {
      "gone-site.com": { firstFail: at(0), failDays: ["2026-12-01", "2026-12-08", "2026-12-15"] },
    },
  });
  const s = d.state(14);
  assert.equal(s.status, "ok");
  assert.equal(s.weekly, true);
  assert.deepEqual(s.gone, { "gone-site.com": at(0) });
});

test("damaged, cut-off, foreign or missing check files mean 'off, no history' and are left alone", () => {
  const d = drive(LOGINS);
  assert.equal(d.state().status, "missing");
  assert.equal(cli(["site-weekly", d.root], [vk(d.v), "on"]).code, 0);
  const good = readFileSync(sitesPath(d.root));
  const damaged = Buffer.from(good);
  damaged[50] ^= 1; // flipped, not set: a set value can match the random byte already there
  const cases = {
    damaged,
    cut: good.subarray(0, good.length - 10),
    junk: Buffer.from("not a check file at all, not even close"),
  };
  for (const [name, bytes] of Object.entries(cases)) {
    writeFileSync(sitesPath(d.root), bytes);
    const s = d.state();
    assert.equal(s.status, "damaged", name);
    assert.equal(s.weekly, false, name);
    assert.deepEqual(readFileSync(sitesPath(d.root)), bytes, `${name}: changed by reading`);
  }
  nodeWriteSites(d.root, d.v, "00".repeat(16), {
    version: 1,
    weekly: true,
    lastValidRun: null,
    lastAttempt: null,
    lastAttemptValid: false,
    hosts: {},
  });
  assert.equal(d.state().status, "foreign");
  // The next check replaces a damaged or foreign file.
  d.run(0, UP);
  assert.equal(d.state().status, "ok");
});

test("a newer PlugPass's check file is never overwritten", () => {
  const d = drive(LOGINS);
  const newer = nodeWriteSites(d.root, d.v, vaultId(d.root, d.v), { version: 2 }, 2);
  assert.equal(d.state().status, "newer");
  writeFileSync(d.probe, JSON.stringify(UP));
  const r = cli(["site-check", d.root], [vk(d.v)], { PLUGPASS_FAKE_PROBE: d.probe });
  assert.equal(r.code, 6);
  assert.match(r.err, /newer PlugPass/);
  assert.deepEqual(d.asked(), [], "probed anyway");
  assert.notEqual(cli(["site-weekly", d.root], [vk(d.v), "on"]).code, 0);
  assert.deepEqual(readFileSync(sitesPath(d.root)), newer);
});

test("a check never changes the vault file", () => {
  const d = drive(LOGINS);
  const before = readFileSync(vaultPath(d.root));
  d.run(0, GONE);
  cli(["site-weekly", d.root], [vk(d.v), "on"]);
  assert.deepEqual(readFileSync(vaultPath(d.root)), before);
});

test("a drive pulled out mid-save leaves the old check file", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  const old = readFileSync(sitesPath(d.root));
  writeFileSync(d.probe, JSON.stringify(UP));
  const r = cli(["site-check", d.root], [vk(d.v)], {
    PLUGPASS_FAKE_PROBE: d.probe,
    PLUGPASS_FAKE_NOW: at(1),
    PLUGPASS_TEST_CUT_WRITE: "sites-temp-written",
  });
  assert.equal(r.code, 99);
  assert.deepEqual(readFileSync(sitesPath(d.root)), old);
  assert.equal(d.state(1).hosts["gone-site.com"].failDays.length, 1);
});

test("changing the vault passphrase keeps the site checks", () => {
  const d = drive(LOGINS);
  d.run(0, GONE);
  cli(["site-weekly", d.root], [vk(d.v), "on"]);
  const r = cli(["vault-passphrase", d.root], [vk(d.v), `${PASS} new`]);
  assert.equal(r.code, 0, r.err);
  const buf = readFileSync(vaultPath(d.root));
  const base = pbkdf2Sync(
    Buffer.from(`${PASS} new`, "utf8"),
    buf.subarray(32, 48),
    buf.readInt32LE(28),
    32,
    "sha256",
  );
  const wrap = buf.subarray(48, 144);
  const dd = createDecipheriv(
    "aes-256-cbc",
    hmac(base, "PlugPass vault wrap enc v1"),
    wrap.subarray(0, 16),
  );
  const v2 = Buffer.concat([dd.update(wrap.subarray(16, 64)), dd.final()]);
  assert.notDeepEqual(v2, d.v);
  const s = JSON.parse(cli(["site-state", d.root], [vk(v2)]).out);
  assert.equal(s.status, "ok");
  assert.equal(s.weekly, true);
  assert.deepEqual(s.hosts["gone-site.com"].failDays, ["2026-12-01"]);
  assert.throws(
    () => nodeReadSites(readFileSync(sitesPath(d.root)), d.v),
    "the old key still opens it",
  );
});

test("a check and a settings change at the same time both keep their part", async () => {
  const d = drive(LOGINS);
  writeFileSync(d.probe, JSON.stringify(GONE));
  const slow = new Promise((resolve) => {
    const p = spawn(exe, ["site-check", d.root], {
      env: {
        ...process.env,
        PLUGPASS_HOME: home,
        PLUGPASS_FAKE_PROBE: d.probe,
        PLUGPASS_FAKE_PROBE_DELAY_MS: "1500",
        PLUGPASS_FAKE_NOW: at(0),
      },
    });
    p.stdin.end(`${vk(d.v)}\r\n`);
    p.on("close", resolve);
  });
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(cli(["site-weekly", d.root], [vk(d.v), "on"]).code, 0); // saved while the check probes
  assert.equal(await slow, 0);
  const s = d.state();
  assert.equal(s.weekly, true, "the check's save lost the setting");
  assert.deepEqual(s.hosts["gone-site.com"].failDays, ["2026-12-01"]);
});
