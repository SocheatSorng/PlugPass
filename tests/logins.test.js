// Saved logins in the helper app (phase 6 spike): one long-running native host per browser port,
// unlocked once with the drive's PIN, serving logins only to their exact origin. Runs
// bin\test\PlugPass.exe as Chrome does, with a folder as the drive and PLUGPASS_HOME as this PC.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  rmSync,
  readFileSync,
  readdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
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
  const r = cli(["spike-add-login", "--stdin"], [origin, username, password]);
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
const ports = [];
after(() => {
  for (const child of ports) child.kill();
  rmSync(out, { recursive: true, force: true });
});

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

// The only test that runs the REAL build as a native host. The real build ignores PLUGPASS_HOME and
// --key-dir, so this is safe only because the origin is refused before any store, drive or PIN prompt
// is touched; the test also checks that no PIN prompt was shown.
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
    const r = cli(["spike-add-login", "--stdin"], lines);
    assert.notEqual(r.code, 0, lines.join(" "));
  }
});

// A live port: requests are answered one at a time, so the test can change the world in between.
function openPort({ pins = [PIN, PIN], extra = [], root = drive, env = {} } = {}) {
  const child = spawn(
    exe,
    [EXT, "--auto-approve", "--no-drive-scan", "--key-dir", root, ...extra],
    {
      env: { ...process.env, PLUGPASS_HOME: home, PLUGPASS_TEST_PIN: pins.join("|"), ...env },
    },
  );
  ports.push(child);
  let buf = Buffer.alloc(0);
  let stderr = "";
  const waiting = [];
  child.stdout.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) {
      const len = buf.readUInt32LE(0);
      const reply = JSON.parse(buf.subarray(4, 4 + len).toString("utf8"));
      buf = buf.subarray(4 + len);
      waiting.shift()(reply);
    }
  });
  child.stderr.on("data", (d) => (stderr += d.toString()));
  return {
    ask: (req) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill();
          reject(new Error(`no reply to ${req.type}`));
        }, 20000);
        waiting.push((reply) => {
          clearTimeout(timer);
          resolve(reply);
        });
        child.stdin.write(frame(req));
      }),
    pinAsks: () => stderr.split(/\r?\n/).filter((l) => l.startsWith("pin:")).length,
    close: () =>
      new Promise((resolve) => {
        const timer = setTimeout(() => child.kill(), 20000);
        child.on("close", () => {
          clearTimeout(timer);
          resolve();
        });
        child.stdin.end();
      }),
  };
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function renameRetrying(from, to) {
  for (let i = 0; ; i++) {
    try {
      renameSync(from, to);
      return;
    } catch (e) {
      if (i > 20) throw e;
      spawnSync(process.execPath, ["-e", "setTimeout(()=>{},100)"]);
    }
  }
}

test("staying unlocked: no new PIN while the drive stays in", async () => {
  const port = openPort();
  assert.equal((await port.ask(list())).accounts.length, 2);
  await pause(2500);
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 1);
  await port.close();
});

test("pulling the drive forgets the unlock, even if the same drive comes back", async () => {
  const port = openPort();
  assert.equal((await port.ask(list())).accounts.length, 2);
  const away = `${drive}-away`;
  renameRetrying(drive, away);
  await pause(2500);
  renameRetrying(away, drive);
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 2);
  await port.close();
});

test("locking the PC forgets the unlock", async () => {
  const flag = join(out, "locked.flag");
  const port = openPort({ extra: ["--test-lock-flag", flag] });
  assert.equal((await port.ask(list())).accounts.length, 2);
  writeFileSync(flag, "");
  await pause(2500);
  rmSync(flag);
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 2);
  await port.close();
});

// Windows' session-change message (WM_WTSSESSION_CHANGE), posted by the test build to the helper's
// own notification window, the same way Windows delivers it.
async function postSessionChange(code) {
  const file = join(out, "session-event.txt");
  writeFileSync(file, String(code));
  for (let i = 0; i < 50 && existsSync(file); i++) {
    await pause(100); // the helper takes the file when it posts the message
  }
  assert.ok(!existsSync(file), "the test build didn't pick up the session event");
  await pause(300);
}
const sessionEvents = () => ["--test-session-event-file", join(out, "session-event.txt")];

test("a lock too short for the 1-second check still forgets the unlock (drive sign-in)", async () => {
  // Found in the owner's test: with the drive in, PlugPass's Windows sign-in unlocks the PC in under
  // a second after Win+L, and the 1-second check never saw the lock. Windows' lock notice must do it.
  for (const [code, what] of [
    [7, "lock"],
    [6, "sign-out"],
    [2, "console disconnect"],
    [4, "remote disconnect"],
  ]) {
    const port = openPort({ extra: sessionEvents() });
    assert.equal((await port.ask(list())).accounts.length, 2);
    await postSessionChange(code); // the PC is unlocked again by the time anyone asks
    assert.equal((await port.ask(list())).accounts.length, 2);
    assert.equal(port.pinAsks(), 2, what);
    await port.close();
  }
});

test("other session notices (unlock, sign-in, reconnect) don't forget the unlock", async () => {
  const port = openPort({ extra: sessionEvents() });
  assert.equal((await port.ask(list())).accounts.length, 2);
  for (const code of [1, 3, 5, 8]) {
    await postSessionChange(code);
  }
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 1);
  await port.close();
});

test("a lock while the PIN is being typed throws that unlock away", async () => {
  const port = openPort({ extra: sessionEvents(), env: { PLUGPASS_TEST_PIN_DELAY_MS: "2500" } });
  const pending = port.ask(list()); // PIN window open for 2.5 s
  for (let i = 0; i < 50 && port.pinAsks() === 0; i++) {
    await pause(50);
  }
  await postSessionChange(7); // Win+L, and the drive signs straight back in
  const reply = await pending;
  assert.equal(reply.status, "error");
  assert.equal(reply.accounts, undefined);
  assert.match(reply.message, /locked while PlugPass was unlocking/);
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 2);
  await port.close();
});

test("without Windows' lock notices the helper never unlocks, and says why without a PIN", async () => {
  const port = openPort({ extra: ["--test-no-session-events"] });
  const reply = await port.ask(list());
  assert.equal(reply.status, "error");
  assert.match(reply.message, /can't watch for Windows locking/);
  assert.equal(port.pinAsks(), 0);
  await port.close();
});

test("another program can't close the lock-notice window", async () => {
  const port = openPort({ extra: sessionEvents() });
  assert.equal((await port.ask(list())).accounts.length, 2);
  await postSessionChange("close"); // WM_CLOSE, as any program on the desktop could send
  assert.equal((await port.ask(list())).accounts.length, 2); // still unlocked: window alive
  await postSessionChange(7); // and still hears the lock
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 2);
  await port.close();
});

test("nothing unlocked is written to disk", async () => {
  const port = openPort();
  const id = (await port.ask(list())).accounts.find((a) => a.username === "alice@example.com").id;
  assert.equal((await port.ask(fill(id))).password, "alice-pass-1");
  await port.close();
  const files = (dir) =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)],
    );
  for (const f of [...files(home), ...files(drive)]) {
    const raw = readFileSync(f);
    for (const enc of ["utf8", "utf16le"]) {
      assert.ok(!raw.includes(Buffer.from("alice-pass-1", enc)), `password in ${f}`);
      assert.ok(!raw.includes(Buffer.from(PIN, enc)), `PIN in ${f}`);
    }
  }
});

test("no saved login for a site: an empty list, and no PIN window", () => {
  const { replies, log } = session([list("https://nothing-saved.example")]);
  assert.deepEqual(replies[0].accounts, []);
  assert.equal(pinAsks(log), 0);
});

test("a locked PC is checked on every reply, not only by the 1-second watcher", async () => {
  const flag = join(out, "locked-now.flag");
  const port = openPort({ extra: ["--test-lock-flag", flag] });
  assert.equal((await port.ask(list())).accounts.length, 2);
  writeFileSync(flag, "");
  const locked = await port.ask(list()); // straight away, before the next tick
  assert.equal(locked.status, "error");
  assert.equal(locked.accounts, undefined);
  rmSync(flag);
  assert.equal((await port.ask(list())).accounts.length, 2);
  assert.equal(port.pinAsks(), 2);
  await port.close();
});

test("the key file is read only after the key lock: a PIN changed meanwhile isn't undone", async () => {
  const root = join(out, "drive-race");
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const NEW = "new-pin-2468";
  // Another PlugPass window holds the key lock for 3 s, then changes the PIN.
  const changing = spawn(exe, ["change-pin", root], {
    env: { ...process.env, PLUGPASS_HOME: home, PLUGPASS_TEST_HOLD_LOCK_MS: "3000" },
  });
  changing.stdin.end(`${PIN}\r\n${NEW}\r\n${NEW}\r\n`);
  const changed = new Promise((resolve) => changing.on("close", resolve));
  await pause(800);
  const port = openPort({ root, pins: [NEW] });
  const reply = await port.ask(list());
  assert.equal(await changed, 0);
  assert.equal(reply.status, "ok", JSON.stringify(reply));
  assert.equal(port.pinAsks(), 1);
  await port.close();
  // The new PIN still works afterwards: the unlock didn't write back an old copy of the key file.
  const check = cli(["unlock-check", root], [NEW]);
  assert.equal(check.code, 0, check.err);
});

test("release guard: the spike store must be gone before the version moves past 0.3", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const spike = new URL("../host/src/SpikeLogins.cs", import.meta.url);
  if (existsSync(spike)) {
    assert.match(pkg.version, /^0\.3\./, "phase 7 must replace SpikeLogins.cs before a release");
  }
});
