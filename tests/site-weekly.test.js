// Site checks, phase 11 task 4 (docs/phase11-plan.md): the weekly check runs inside the long-running
// native host while the saved logins are unlocked, only when the owner turned it on and it is due.
// A lock cancels it, and fills keep answering while it runs. Runs bin\test\PlugPass.exe as Chrome does
// (a folder as the drive, PLUGPASS_HOME as this PC); the network and clock are fakes.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-site-weekly", import.meta.url));
const home = join(out, "home");
const EXT = "chrome-extension://amppkfbnjicgeeakigkmafdllhknaigl/";
const PIN = "correct-horse-1";
const PASS = "weekly site check passphrase";
const SITE = "https://alive-one.com";
const ANSWERS = { "alive-one.com": "up", "alive-two.com": "up", "gone-site.com": "failed" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function cli(args, lines = [], env = {}) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home, ...env },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

const at = (day, hour = 10) =>
  new Date(Date.UTC(2026, 11, 1, hour) + day * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");

let count = 0;
function drive() {
  const root = join(out, `drive${++count}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  for (const [o, u] of [
    [SITE, "ann"],
    ["https://alive-two.com", "bob"],
    ["https://gone-site.com", "cat"],
  ]) {
    assert.equal(cli(["vault-add", root], [`pin:${PIN}`, o, u, `pw-${u}`]).code, 0);
  }
  const probe = join(out, `answers${count}.json`);
  writeFileSync(probe, JSON.stringify(ANSWERS));
  return { root, probe, log: `${probe}.log` };
}

const asked = (d) =>
  existsSync(d.log) ? readFileSync(d.log, "utf8").trim().split(/\r?\n/).filter(Boolean) : [];
const state = (d, day = 0) =>
  JSON.parse(cli(["site-state", d.root], [`pin:${PIN}`], { PLUGPASS_FAKE_NOW: at(day) }).out);
const weekly = (d, on) =>
  assert.equal(cli(["site-weekly", d.root], [`pin:${PIN}`, on ? "on" : "off"]).code, 0);
const lastCheck = (d, day) => {
  writeFileSync(d.probe, JSON.stringify(ANSWERS));
  const r = cli(["site-check", d.root], [`pin:${PIN}`], {
    PLUGPASS_FAKE_PROBE: d.probe,
    PLUGPASS_FAKE_NOW: at(day),
  });
  assert.equal(r.code, 0, r.err);
  rmSync(d.log, { force: true });
};

function frame(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32LE(body.length);
  return Buffer.concat([len, body]);
}

// One browser port kept open: send() a request, wait for its reply.
function port(d, day, env = {}) {
  const p = spawn(exe, [EXT, "--auto-approve", "--no-drive-scan", "--key-dir", d.root], {
    env: {
      ...process.env,
      PLUGPASS_HOME: home,
      PLUGPASS_TEST_PIN: PIN,
      PLUGPASS_FAKE_PROBE: d.probe,
      PLUGPASS_FAKE_NOW: at(day),
      ...env,
    },
  });
  let buf = Buffer.alloc(0);
  const waiting = [];
  p.stdout.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) {
      const len = buf.readUInt32LE(0);
      const reply = JSON.parse(buf.subarray(4, 4 + len).toString("utf8"));
      buf = buf.subarray(4 + len);
      waiting.shift()?.(reply);
    }
  });
  const closed = new Promise((resolve) => p.on("close", resolve));
  return {
    send(obj) {
      const reply = new Promise((resolve) => waiting.push(resolve));
      p.stdin.write(frame(obj));
      return reply;
    },
    async close() {
      p.stdin.end();
      await closed;
    },
  };
}

async function until(check, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (check()) return true;
    await sleep(100);
  }
  return false;
}

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("weekly off (the default): an unlocked helper never probes", async () => {
  const d = drive();
  const p = port(d, 0);
  assert.equal((await p.send({ type: "logins.list", origin: SITE, seq: 1 })).status, "ok");
  await sleep(3000);
  await p.close();
  assert.deepEqual(asked(d), []);
  assert.equal(state(d).status, "missing");
});

test("weekly on and 8 days since the last check: one run after unlock, results kept", async () => {
  const d = drive();
  weekly(d, true);
  lastCheck(d, 0);
  const p = port(d, 8);
  await p.send({ type: "logins.list", origin: SITE, seq: 1 });
  assert.ok(await until(() => asked(d).length === 3), "no weekly run");
  assert.ok(await until(() => state(d, 8).lastValidRun === at(8)), "results not saved");
  await sleep(1500);
  await p.close();
  assert.equal(asked(d).length, 3, "ran more than once");
  assert.deepEqual(state(d, 8).hosts["gone-site.com"].failDays, ["2026-12-01", "2026-12-09"]);
});

test("weekly on but only 6 days since the last check: no run", async () => {
  const d = drive();
  weekly(d, true);
  lastCheck(d, 0);
  const p = port(d, 6);
  await p.send({ type: "logins.list", origin: SITE, seq: 1 });
  await sleep(3000);
  await p.close();
  assert.deepEqual(asked(d), []);
});

test("a lock during the run stops it and keeps nothing; fills answer while it runs", async () => {
  const d = drive();
  weekly(d, true);
  // Each fake probe takes 8 s, so a fill that waited for the check would take far longer than the
  // 5 s allowed; the wide gap keeps this steady on a busy PC (2.5 s vs 2 s once failed in a full run).
  const p = port(d, 0, { PLUGPASS_FAKE_PROBE_DELAY_MS: "8000" });
  const listed = await p.send({ type: "logins.list", origin: SITE, seq: 1 });
  assert.ok(await until(() => asked(d).length >= 1), "no weekly run");
  const started = Date.now();
  const filled = await p.send({
    type: "logins.fill",
    origin: SITE,
    login: listed.accounts[0].id,
    seq: 2,
  });
  assert.equal(filled.status, "ok");
  assert.ok(Date.now() - started < 5000, "the fill waited for the site check");
  assert.equal((await p.send({ type: "logins.lock", seq: 3 })).status, "ok");
  // Longer than a probe: a run that ignored the lock would have finished and saved by now.
  await sleep(10000);
  await p.close();
  assert.equal(
    existsSync(join(d.root, "PlugPass", "plugpass.ppsites")),
    true,
    "weekly setting file",
  );
  const s = state(d);
  assert.equal(s.lastAttempt, null, "a cancelled run was recorded");
  assert.deepEqual(s.hosts, {});
});
