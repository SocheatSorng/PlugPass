// Saved logins in the helper app: one long-running native host per browser port, serving logins
// from the vault on the drive (phase 7) only to their exact origin. It unlocks once: with the drive's
// PIN on the PC that set it up, otherwise with the vault passphrase in the helper's own window. Runs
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
const PASS = "logins test passphrase";
const otherPc = join(out, "other-pc-home");

function cli(args, lines = [], pcHome = home) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: pcHome },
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
// pin:/passphrase:/confirm:/tell: lines the scripted prompt logged.
function session(
  requests,
  {
    pins = [PIN],
    root = drive,
    decision = "--auto-approve",
    pcHome = home,
    passphrases = [],
    env = {},
  } = {},
) {
  const args = [EXT, decision, "--no-drive-scan", ...(root ? ["--key-dir", root] : [])];
  const r = spawnSync(exe, args, {
    input: Buffer.concat(requests.map(frame)),
    env: {
      ...process.env,
      PLUGPASS_HOME: pcHome,
      PLUGPASS_TEST_PIN: pins.join("|"),
      PLUGPASS_TEST_PASSPHRASE: passphrases.join("|"),
      ...env,
    },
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
    .filter((l) => /^(pin|passphrase|confirm|tell|save):/.test(l));
  return { replies, log, stdout: r.stdout, stderr: r.stderr.toString(), code: r.status };
}

const pinAsks = (log) => log.filter((l) => l.startsWith("pin:")).length;
const passphraseAsks = (log) => log.filter((l) => l.startsWith("passphrase:"));
const list = (origin = SITE, seq = 1) => ({ type: "logins.list", origin, seq });
const fill = (login, origin = SITE, seq = 2) => ({ type: "logins.fill", origin, login, seq });

function addLogin(origin, username, password, root = drive) {
  const r = cli(["vault-add", root], [`pin:${PIN}`, origin, username, password]);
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
  const v = cli(["vault-create", drive], [PIN, PASS]);
  assert.equal(v.code, 0, v.err);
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

test("a drive without saved logins: an empty list, and no PIN window", () => {
  const root = join(out, "drive-no-vault");
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const { replies, log } = session([list(), fill("anything")], { root });
  assert.deepEqual(replies[0].accounts, []);
  assert.equal(replies[1].name, "NotFoundError");
  assert.equal(pinAsks(log), 0);
});

test("once unlocked, a site with nothing saved answers without another PIN", () => {
  const { replies, log } = session([list(), list("https://nothing-saved.example")]);
  assert.equal(replies[0].accounts.length, 2);
  assert.deepEqual(replies[1].accounts, []);
  assert.equal(pinAsks(log), 1);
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
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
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

test("the phase 6 spike store and its command are gone", () => {
  for (const f of ["SpikeLogins.cs", "SpikeAddLoginForm.cs"]) {
    assert.ok(!existsSync(new URL(`../host/src/${f}`, import.meta.url)), f);
  }
  assert.equal(cli(["spike-add-login", "--stdin"], [SITE, "u", "pw-x"]).code, 2);
});

test("another PC: the passphrase window opens the vault, never the PIN", () => {
  mkdirSync(otherPc, { recursive: true });
  const id = session([list()]).replies[0].accounts.find((a) => a.username === "bob").id;
  const { replies, log } = session([list(), fill(id)], { pcHome: otherPc, passphrases: [PASS] });
  assert.equal(pinAsks(log), 0);
  assert.deepEqual(passphraseAsks(log), ["passphrase:example.com:wait=0"]);
  assert.equal(replies[0].accounts.length, 2);
  assert.equal(replies[1].password, "bob-pass-2");
  const cancelled = session([list()], { pcHome: otherPc, passphrases: [] });
  assert.equal(cancelled.replies[0].status, "error");
  assert.equal(cancelled.replies[0].accounts, undefined);
});

test("wrong passphrases wait longer each time (1, 2, 4 s ...), and the right one still opens", () => {
  mkdirSync(otherPc, { recursive: true });
  const unit = 300; // the test build's "second" for the back-off
  const started = Date.now();
  const { replies, log } = session([list()], {
    pcHome: otherPc,
    passphrases: ["wrong passphrase 1", "wrong passphrase 2", "wrong passphrase 3", PASS],
    env: { PLUGPASS_TEST_BACKOFF_MS: String(unit) },
  });
  const elapsed = Date.now() - started;
  assert.equal(replies[0].accounts.length, 2);
  const asks = passphraseAsks(log);
  assert.deepEqual(
    asks.map((l) => l.split(":")[2]),
    ["wait=0", "wait=1", "wait=2", "wait=4"],
  );
  assert.ok(
    asks.slice(1).every((l) => /doesn't open/.test(l)),
    asks.join("\n"),
  );
  assert.ok(elapsed >= (1 + 2 + 4) * unit, `only ${elapsed} ms`);
});

test("the back-off grows to 30 seconds and stays there", () => {
  mkdirSync(otherPc, { recursive: true });
  const { log } = session([list()], {
    pcHome: otherPc,
    passphrases: Array.from({ length: 8 }, (_, i) => `wrong passphrase ${i}`),
    env: { PLUGPASS_TEST_BACKOFF_MS: "5" },
  });
  assert.deepEqual(
    passphraseAsks(log).map((l) => Number(l.split(":")[2].slice(5))),
    [0, 1, 2, 4, 8, 16, 30, 30, 30], // the 9th ask is cancelled (no more passphrases)
  );
});

test("after the key file is erased the passphrase opens the vault; a new key can be linked", () => {
  const root = join(out, "drive-wiped");
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  addLogin(SITE, "dave", "dave-pass-4", root);
  for (let i = 1; i <= 8; i++) cli(["unlock-check", root], [`wrong-pin-${i}`]);
  assert.ok(!existsSync(join(root, "PlugPass", "plugpass.ppkey")), "key erased");

  const wiped = session([list()], { root, passphrases: [PASS] });
  assert.equal(pinAsks(wiped.log), 0);
  assert.equal(passphraseAsks(wiped.log).length, 1);
  assert.deepEqual(
    wiped.replies[0].accounts.map((a) => a.username),
    ["dave"],
  );

  // A new key on the drive: its PIN opens the key, the passphrase the vault, then PlugPass offers
  // to link them; afterwards the PIN alone is enough.
  const PIN2 = "new-pin-after-wipe";
  assert.equal(cli(["create-key", root], [PIN2, PIN2]).code, 0);
  const relink = session([list()], { root, pins: [PIN2], passphrases: [PASS] });
  assert.equal(pinAsks(relink.log), 1);
  assert.equal(passphraseAsks(relink.log).length, 1);
  assert.equal(relink.log.filter((l) => l.startsWith("confirm:")).length, 1);
  assert.equal(relink.replies[0].accounts.length, 1);
  const after = session([list()], { root, pins: [PIN2] });
  assert.equal(passphraseAsks(after.log).length, 0);
  assert.equal(after.replies[0].accounts.length, 1);
});

// Checkpoint B review fixes.

function vaultDrive(name, logins) {
  const root = join(out, name);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  for (const [user, pw] of logins) addLogin(SITE, user, pw, root);
  return root;
}

test("logins changed or deleted in the Saved logins window are seen at once by the browser", async () => {
  const root = vaultDrive("drive-live", [
    ["erin", "erin-pass-1"],
    ["frank", "frank-pass-1"],
  ]);
  const port = openPort({ root, pins: [PIN] });
  const accounts = (await port.ask(list())).accounts;
  const erin = accounts.find((a) => a.username === "erin").id;
  const frank = accounts.find((a) => a.username === "frank").id;
  // Another PlugPass process (like the Saved logins window) deletes one and changes the other.
  assert.equal(cli(["vault-delete", root], [`pin:${PIN}`, erin]).code, 0);
  assert.equal(
    cli(["vault-update", root], [`pin:${PIN}`, frank, SITE, "frank", "frank-pass-2"]).code,
    0,
  );
  const gone = await port.ask(fill(erin));
  assert.equal(gone.name, "NotFoundError");
  assert.equal(gone.password, undefined);
  assert.equal((await port.ask(fill(frank))).password, "frank-pass-2");
  assert.deepEqual(
    (await port.ask(list())).accounts.map((a) => a.username),
    ["frank"],
  );
  assert.equal(port.pinAsks(), 1, "still the one unlock");
  await port.close();
});

test("another vault file put in place while unlocked forgets the unlock", async () => {
  const root = vaultDrive("drive-swap-a", [["gina", "gina-pass-1"]]);
  const other = vaultDrive("drive-swap-b", [["hank", "hank-pass-1"]]);
  const port = openPort({ root, pins: [PIN, PIN] });
  assert.deepEqual(
    (await port.ask(list())).accounts.map((a) => a.username),
    ["gina"],
  );
  const vaultFile = (r) => join(r, "PlugPass", "plugpass.ppvault");
  rmSync(`${vaultFile(root)}.bak`, { force: true });
  writeFileSync(vaultFile(root), readFileSync(vaultFile(other)));
  await pause(2500);
  const reply = await port.ask(list());
  assert.equal(port.pinAsks(), 2, "asked again");
  // The swapped-in vault belongs to another key: the PIN does not open it, and no passphrase is typed.
  assert.equal(reply.status, "error");
  assert.equal(reply.accounts, undefined);
  await port.close();
});

// ---- Save after login (phase 8): logins.save ----

const SAVE_SITE = "https://save.example";
const save = (username, password, { origin = SAVE_SITE, inside = null, seq = 5 } = {}) => ({
  type: "logins.save",
  origin,
  username,
  password,
  inside,
  seq,
});
const vaultBytes = (root) => readFileSync(join(root, "PlugPass", "plugpass.ppvault"));
const saveAsks = (log) => log.filter((l) => l.startsWith("save:"));
let saveDrives = 0;
function freshVault() {
  const root = join(out, `save-drive-${++saveDrives}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  return root;
}
const answers = (list, extra = {}) => ({ PLUGPASS_TEST_SAVE: list.join("|"), ...extra });
function savedFor(root, origin = SAVE_SITE) {
  const r = session([list(origin, 1)], { root });
  return r.replies[0].accounts.map((a) => a.username).sort();
}
function passwordOf(root, username, origin = SAVE_SITE) {
  const first = session([list(origin, 1)], { root });
  const id = first.replies[0].accounts.find((a) => a.username === username).id;
  return session([fill(id, origin, 2)], { root }).replies[0].password;
}

test("save: at most 10 save windows between locks, all sites together (rotating subdomains)", () => {
  const root = freshVault();
  const requests = Array.from({ length: 12 }, (_, i) =>
    save(`u${i}`, `pw-${i}`, { origin: `https://s${i}.save.example`, seq: 10 + i }),
  );
  const r = session(requests, { root }); // nobody answers: each window counts as Not now
  assert.equal(saveAsks(r.log).length, 10);
  assert.deepEqual(
    r.replies.slice(10).map((x) => x.result),
    ["declined", "declined"],
  );
});

test("save: a new login, locked vault: the save window first, then the PIN; then it fills", () => {
  const root = freshVault();
  const r = session([save("dora", "dora-pass-1")], { root, env: answers(["save"]) });
  assert.deepEqual(r.replies[0], { status: "ok", result: "saved", seq: 5 });
  assert.equal(r.log[0], "save:new:save.example::dora");
  assert.match(r.log[1], /^pin:get:save\.example:/);
  assert.equal(passwordOf(root, "dora"), "dora-pass-1");
});

test("save: the same login already saved: no window, nothing written", () => {
  const root = freshVault();
  session([save("dora", "same-pw")], { root, env: answers(["save"]) });
  const before = vaultBytes(root);
  // Unlocked first (a list), then the same login: no window at all.
  const r = session([list(SAVE_SITE, 1), save("dora", "same-pw")], { root });
  assert.deepEqual(r.replies[1], { status: "ok", result: "same", seq: 5 });
  assert.deepEqual(saveAsks(r.log), []);
  assert.ok(vaultBytes(root).equals(before));
  // Locked: PlugPass asks to save first (it can't know yet), then finds it's the same: nothing written.
  const locked = session([save("dora", "same-pw")], { root, env: answers(["save"]) });
  assert.equal(locked.replies[0].result, "same");
  assert.ok(vaultBytes(root).equals(before));
});

test("save: a changed password asks 'Update' (unlocked) and replaces the saved one", () => {
  const root = freshVault();
  session([save("dora", "old-pw")], { root, env: answers(["save"]) });
  const r = session([list(SAVE_SITE, 1), save("dora", "new-pw")], {
    root,
    env: answers(["save"]),
  });
  assert.deepEqual(saveAsks(r.log), ["save:update:save.example::dora"]);
  assert.equal(r.replies[1].result, "updated");
  assert.equal(passwordOf(root, "dora"), "new-pw");
  assert.deepEqual(savedFor(root), ["dora"]);
});

test("save: locked vault and a changed password: Update is asked separately after the PIN", () => {
  const root = freshVault();
  session([save("dora", "old-pw")], { root, env: answers(["save"]) });
  const before = vaultBytes(root);
  const no = session([save("dora", "typo-pw")], { root, env: answers(["save", "notnow"]) });
  assert.deepEqual(saveAsks(no.log), [
    "save:new:save.example::dora",
    "save:update:save.example::dora",
  ]);
  assert.equal(no.replies[0].result, "declined");
  assert.ok(vaultBytes(root).equals(before));
  const yes = session([save("dora", "new-pw")], { root, env: answers(["save", "save"]) });
  assert.equal(yes.replies[0].result, "updated");
  assert.equal(passwordOf(root, "dora"), "new-pw");
});

test("save: Not now changes nothing, asks no PIN, and isn't asked again until the helper locks", () => {
  const root = freshVault();
  const before = vaultBytes(root);
  const r = session(
    [
      save("erin", "pw-1", { seq: 1 }),
      save("erin", "pw-1", { seq: 2 }),
      save("erin", "pw-2", { seq: 3 }),
      { type: "logins.lock", seq: 4 },
      save("erin", "pw-1", { seq: 5 }),
    ],
    { root, env: answers(["notnow", "notnow"]) },
  );
  assert.deepEqual(
    r.replies.map((x) => x.result ?? x.status),
    ["declined", "declined", "declined", "ok", "declined"],
  );
  assert.equal(saveAsks(r.log).length, 2); // first time, and again after the lock
  assert.equal(pinAsks(r.log), 0);
  assert.ok(vaultBytes(root).equals(before));
});

test("save: no drive, or a drive without a vault: 'skipped', no window", () => {
  const none = session([save("x", "pw")], { root: null, env: answers(["save"]) });
  assert.deepEqual(none.replies[0], { status: "ok", result: "skipped", seq: 5 });
  assert.deepEqual(none.log, []);
  const root = join(out, "save-no-vault");
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const noVault = session([save("x", "pw")], { root, env: answers(["save"]) });
  assert.equal(noVault.replies[0].result, "skipped");
  assert.deepEqual(noVault.log, []);
});

test("save: two accounts on one site are both kept and both offered", () => {
  const root = freshVault();
  session([save("dora", "dora-pw"), save("eve", "eve-pw", { seq: 6 })], {
    root,
    env: answers(["save", "save"]),
  });
  assert.deepEqual(savedFor(root), ["dora", "eve"]);
  assert.equal(passwordOf(root, "eve"), "eve-pw");
});

test("save: no username on the page: the one typed in the save window is used", () => {
  const root = freshVault();
  const r = session([save(null, "pw-typed")], {
    root,
    env: answers(["save"], { PLUGPASS_TEST_SAVE_USERNAME: "typed-user" }),
  });
  assert.equal(r.log[0], "save:new:save.example::");
  assert.equal(r.replies[0].result, "saved");
  assert.deepEqual(savedFor(root), ["typed-user"]);
});

test("save: a login in a frame names the site around it", () => {
  const root = freshVault();
  const r = session([save("dora", "pw", { inside: "news.example" })], { root });
  assert.equal(r.log[0], "save:new:save.example:news.example:dora");
});

test("save: http, look-alike and oversized requests are refused with no window", () => {
  const root = freshVault();
  const before = vaultBytes(root);
  const bad = [
    save("x", "pw", { origin: "http://save.example" }),
    save("x", "pw", { origin: "https://Save.example" }),
    save("x", "pw", { origin: "https://save.example/login" }),
    save("x", "pw", { origin: "https://user@save.example" }),
    save("x", "p".repeat(1025)),
    save("u".repeat(1025), "pw"),
    save("x", ""),
    save("x", "pw", { inside: "i".repeat(256) }),
  ];
  const r = session(bad, { root, env: answers(bad.map(() => "save")) });
  assert.equal(r.replies.length, bad.length);
  for (const reply of r.replies) assert.equal(reply.status, "error", JSON.stringify(reply));
  assert.deepEqual(r.log, []);
  assert.ok(vaultBytes(root).equals(before));
});

test("save: the password never appears in the helper's output or logs", () => {
  const root = freshVault();
  const secret = "Sav3d-Pa55word-xyz";
  const r = session([save("dora", secret), list(SAVE_SITE, 6)], { root, env: answers(["save"]) });
  assert.equal(r.replies[0].result, "saved");
  assert.ok(!r.stdout.toString("utf8").includes(secret));
  assert.ok(!r.stderr.includes(secret));
  for (const f of readdirSync(home, { recursive: true })) {
    const p = join(home, String(f));
    try {
      assert.ok(!readFileSync(p).includes(secret), p);
    } catch (e) {
      if (e.code !== "EISDIR") throw e;
    }
  }
});

test("save: after Not now, other usernames on that site aren't asked either (until the lock)", () => {
  const root = freshVault();
  const r = session(
    [
      save("erin", "pw-1", { seq: 1 }),
      save("someone-else", "pw-2", { seq: 2 }),
      save(null, "pw-3", { seq: 3 }),
      save("frank", "pw-4", { seq: 4, origin: "https://other-save.example" }),
    ],
    { root, env: answers(["notnow", "notnow"]) },
  );
  assert.deepEqual(
    r.replies.map((x) => x.result),
    ["declined", "declined", "declined", "declined"],
  );
  assert.deepEqual(saveAsks(r.log), [
    "save:new:save.example::erin",
    "save:new:other-save.example::frank",
  ]);
});

test("save: at most 3 save windows per site between locks", () => {
  const root = freshVault();
  const users = ["u1", "u2", "u3", "u4"];
  const r = session(
    users.map((u, i) => save(u, `pw-${u}`, { seq: i + 1 })),
    { root, env: answers(users.map(() => "save")) },
  );
  assert.deepEqual(
    r.replies.map((x) => x.result),
    ["saved", "saved", "saved", "declined"],
  );
  assert.equal(saveAsks(r.log).length, 3);
  assert.deepEqual(savedFor(root), ["u1", "u2", "u3"]);
});

test("save: a window nobody answers (timeout) counts as Not now but isn't remembered", () => {
  const root = freshVault();
  const r = session([save("ted", "pw-1", { seq: 1 }), save("ted", "pw-1", { seq: 2 })], {
    root,
    env: answers(["timeout", "save"]),
  });
  assert.deepEqual(
    r.replies.map((x) => x.result),
    ["declined", "saved"],
  );
  assert.equal(saveAsks(r.log).length, 2);
});

test("save: the window shows a page's username without control characters, 64 characters at most", () => {
  const root = freshVault();
  const tricky = `bob\nThis login is for accounts.google.com${String.fromCharCode(0x202e)}moc.live`;
  const long = `${"x".repeat(80)}@example.com`;
  const r = session([save(tricky, "pw", { seq: 1 }), save(long, "pw", { seq: 2 })], { root });
  assert.equal(
    r.log[0],
    "save:new:save.example::bob This login is for accounts.google.com moc.live",
  );
  // Not now on the first: the site is quiet now, so the long one is checked on another site.
  const r2 = session([save(long, "pw", { origin: "https://long.example" })], { root });
  assert.match(r2.log[0], /^save:new:long\.example::x{64}[^x]{1,3}$/); // 64 x, then the ellipsis
  assert.equal(r.replies[1].result, "declined");
});
