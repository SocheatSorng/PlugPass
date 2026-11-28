// Saved logins in the helper app (phase 6 spike): one long-running native host per browser port,
// unlocked once with the drive's PIN, serving logins only to their exact origin. Runs
// bin\test\PlugPass.exe as Chrome does, with a folder as the drive and PLUGPASS_HOME as this PC.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-logins", import.meta.url));
const home = join(out, "home");
const drive = join(out, "drive");
const EXT = "chrome-extension://amppkfbnjicgeeakigkmafdllhknaigl/";
const PIN = "correct-horse-1";
const SITE = "https://example.com";
const storePath = join(home, "spike-logins.bin");

function cli(args, lines = []) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

function frame(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32LE(body.length);
  return Buffer.concat([len, body]);
}

// Sends several messages on one "port" (one helper process). Returns every reply and the
// pin:/tell: lines the scripted prompt logged.
function session(requests, { pins = [PIN], root = drive, decision = "--auto-approve" } = {}) {
  const args = [EXT, decision, "--no-drive-scan", ...(root ? ["--key-dir", root] : [])];
  const r = spawnSync(exe, args, {
    input: Buffer.concat(requests.map(frame)),
    env: { ...process.env, PLUGPASS_HOME: home, PLUGPASS_TEST_PIN: pins.join("|") },
    timeout: 60000,
  });
  const replies = [];
  let pos = 0;
  while (pos + 4 <= r.stdout.length) {
    const len = r.stdout.readUInt32LE(pos);
    replies.push(JSON.parse(r.stdout.subarray(pos + 4, pos + 4 + len).toString("utf8")));
    pos += 4 + len;
  }
  const log = r.stderr
    .toString()
    .split(/\r?\n/)
    .filter((l) => /^(pin|tell):/.test(l));
  return { replies, log, stdout: r.stdout, code: r.status };
}

const pinAsks = (log) => log.filter((l) => l.startsWith("pin:")).length;
const list = (origin = SITE, seq = 1) => ({ type: "logins.list", origin, seq });
const fill = (login, origin = SITE, seq = 2) => ({ type: "logins.fill", origin, login, seq });

function addLogin(origin, username, password) {
  const r = cli(["spike-add-login"], [origin, username, password]);
  assert.equal(r.code, 0, r.err);
  assert.ok(!r.out.includes(password) && !r.err.includes(password), "password printed");
}

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(drive, { recursive: true });
  mkdirSync(home, { recursive: true });
  const r = cli(["create-key", drive], [PIN, PIN]);
  assert.equal(r.code, 0, r.err);
  addLogin(SITE, "alice@example.com", "alice-pass-1");
  addLogin(SITE, "bob", "bob-pass-2");
  addLogin("https://other.example", "carol", "carol-pass-3");
});
after(() => rmSync(out, { recursive: true, force: true }));

test("the PIN is asked once per session; the list holds usernames only", () => {
  const first = session([list()]);
  const id = first.replies[0].accounts.find((a) => a.username === "bob").id;
  const { replies, log, stdout } = session([list(SITE, 7), list(SITE, 8), fill(id, SITE, 9)]);
  assert.equal(pinAsks(log), 1);
  assert.match(log[0], /^pin:get:example\.com:/);
  assert.deepEqual(
    replies.map((r) => r.seq),
    [7, 8, 9],
  );
  assert.deepEqual(replies[0].accounts.map((a) => a.username).sort(), ["alice@example.com", "bob"]);
  assert.ok(!stdout.subarray(0, stdout.indexOf("bob-pass-2")).includes("pass-"), "list leaked");
  for (const a of replies[0].accounts) {
    assert.deepEqual(Object.keys(a).sort(), ["id", "username"]);
  }
  assert.equal(replies[2].status, "ok");
  assert.equal(replies[2].username, "bob");
  assert.equal(replies[2].password, "bob-pass-2");
});

test("logins go only to their exact origin", () => {
  const { replies: mine } = session([list()]);
  const id = mine[0].accounts[0].id;
  const lookAlikes = [
    "https://example.com.evil.test",
    "https://evil-example.com",
    "https://www.example.com",
    "https://example.com:8443",
  ];
  const { replies } = session([
    ...lookAlikes.map((o, i) => list(o, i)),
    fill(id, "https://other.example", 10),
  ]);
  for (const r of replies.slice(0, lookAlikes.length)) {
    assert.equal(r.status, "ok");
    assert.deepEqual(r.accounts, []);
  }
  assert.equal(replies[lookAlikes.length].status, "error");
  assert.equal(replies[lookAlikes.length].name, "NotFoundError");
  assert.equal(replies[lookAlikes.length].password, undefined);
});

test("insecure or malformed origins are refused without asking for the PIN", () => {
  const bad = [
    "http://example.com",
    "https://example.com/",
    "https://example.com/login",
    "https://EXAMPLE.com",
    "https://user@example.com",
    "null",
    "",
    "chrome-extension://amppkfbnjicgeeakigkmafdllhknaigl",
  ];
  const { replies, log } = session([
    ...bad.map((o, i) => list(o, i)),
    { type: "logins.list", seq: 99 },
  ]);
  assert.equal(pinAsks(log), 0);
  assert.equal(replies.length, bad.length + 1);
  for (const r of replies) {
    assert.equal(r.status, "error");
    assert.equal(r.name, "SecurityError");
    assert.equal(r.accounts, undefined);
  }
});

test("test build only: http://localhost and http://127.0.0.1 pages count as their own origin", () => {
  addLogin("http://localhost:8411", "local", "local-pass");
  const { replies } = session([list("http://localhost:8411"), list("http://localhost:8412")]);
  assert.deepEqual(
    replies[0].accounts.map((a) => a.username),
    ["local"],
  );
  assert.deepEqual(replies[1].accounts, []);
});

test("the real build refuses http://localhost (checked before any drive is looked at)", () => {
  const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
  const r = spawnSync(realExe, [EXT], {
    input: frame(list("http://localhost:8411")),
    env: { ...process.env, PLUGPASS_HOME: home },
    timeout: 60000,
  });
  const reply = JSON.parse(r.stdout.subarray(4, 4 + r.stdout.readUInt32LE(0)).toString("utf8"));
  assert.equal(reply.status, "error");
  assert.equal(reply.name, "SecurityError");
});

test("lock forgets the unlock; the next request asks for the PIN again", () => {
  const { replies, log } = session([list(), { type: "logins.lock", seq: 5 }, list()], {
    pins: [PIN, PIN],
  });
  assert.equal(replies[1].status, "ok");
  assert.equal(replies[2].accounts.length, 2);
  assert.equal(pinAsks(log), 2);
});

test("no drive, or Cancel at the PIN: an error and no logins", () => {
  const none = session([list()], { root: null });
  assert.equal(none.replies[0].status, "error");
  assert.equal(pinAsks(none.log), 0);
  const cancelled = session([list()], { decision: "--auto-deny" });
  assert.equal(cancelled.replies[0].status, "error");
  assert.equal(cancelled.replies[0].name, "NotAllowedError");
  assert.equal(cancelled.replies[0].accounts, undefined);
});

test("a wrong PIN asks again; the right one unlocks", () => {
  const { replies, log } = session([list()], { pins: ["wrong-pin-1", PIN] });
  assert.equal(pinAsks(log), 2);
  assert.match(log[1], /Wrong PIN/);
  assert.equal(replies[0].accounts.length, 2);
});

test("unknown login types are refused", () => {
  const { replies } = session([{ type: "logins.export", origin: SITE, seq: 1 }]);
  assert.equal(replies[0].status, "error");
  assert.equal(replies[0].name, "NotSupportedError");
});

test("spike store: passwords are not readable in the file; re-adding replaces", () => {
  const raw = readFileSync(storePath);
  for (const secret of ["alice-pass-1", "bob-pass-2", "carol"]) {
    assert.ok(!raw.includes(Buffer.from(secret, "utf8")), `${secret} readable`);
    assert.ok(!raw.includes(Buffer.from(secret, "utf16le")), `${secret} readable (UTF-16)`);
  }
  addLogin(SITE, "bob", "bob-new-pass");
  const { replies } = session([list()]);
  const bob = replies[0].accounts.filter((a) => a.username === "bob");
  assert.equal(bob.length, 1);
  const filled = session([fill(bob[0].id)]).replies[0];
  assert.equal(filled.password, "bob-new-pass");
  assert.deepEqual(
    readdirSync(home).filter((f) => f.startsWith("spike-logins")),
    ["spike-logins.bin"],
  );
});

test("spike-add-login refuses bad origins and empty fields", () => {
  for (const lines of [
    ["http://example.com", "u", "p"],
    ["https://example.com/login", "u", "p"],
    [SITE, "", "p"],
    [SITE, "u", ""],
  ]) {
    const r = cli(["spike-add-login"], lines);
    assert.notEqual(r.code, 0, lines.join(" "));
  }
});
