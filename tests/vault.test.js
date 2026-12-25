// The vault on the drive (phase 7), format v1: PlugPass\plugpass.ppvault. Node runs the test build's
// vault-* commands and checks the file independently with Node's own crypto, both ways: it unwraps
// and decrypts what the helper wrote, and writes vaults the helper must read or refuse. The first
// stdin line says how to open the vault: "pin:<PIN>" (wrap B, this PC), "passphrase:<text>" (wrap A)
// or, for vaults Node crafted, "v:<hex>" (the vault key itself). A folder under tests/out stands in
// for the drive and PLUGPASS_HOME for this PC; PINs, passphrases and logins are fake.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-vault", import.meta.url));
const home = join(out, "home");
const otherPc = join(out, "other-pc-home");
const PIN = "correct-horse-1";
const PASS = "vault pässphrase for tests";

// Format v1 layout (docs/phase7-plan.md).
const HEADER = 240;
const IV = 16;
const MAC = 32;
const MAX_FILE = 8 * 1024 * 1024;
const WRAP_A = 48;
const WRAP_B = 144;
const WRAP = 96;

const vk = (v) => `v:${v.toString("hex")}`;

const vaultPath = (root) => join(root, "PlugPass", "plugpass.ppvault");
const bakPath = (root) => `${vaultPath(root)}.bak`;
const tmpPath = (root) => `${vaultPath(root)}.tmp`;
const keyPath = (root) => join(root, "PlugPass", "plugpass.ppkey");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const keysFor = (v) => ({
  enc: hmac(v, "PlugPass vault enc v1"),
  mac: hmac(v, "PlugPass vault mac v1"),
});

function cli(args, lines = [], program = exe, pcHome = home, env = {}) {
  const r = spawnSync(program, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: pcHome, ...env },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

const wrapKeys = (base) => ({
  enc: hmac(base, "PlugPass vault wrap enc v1"),
  mac: hmac(base, "PlugPass vault wrap mac v1"),
});

// Node's own unwrapping: IV (16) + AES-256-CBC of V (48) + HMAC-SHA256 over the two (32).
function unwrap(wrap, base) {
  const { enc, mac } = wrapKeys(base);
  assert.deepEqual(hmac(mac, wrap.subarray(0, 64)), wrap.subarray(64, WRAP), "wrap MAC");
  const d = createDecipheriv("aes-256-cbc", enc, wrap.subarray(0, 16));
  const v = Buffer.concat([d.update(wrap.subarray(16, 64)), d.final()]);
  assert.equal(v.length, 32);
  return v;
}

const passBase = (buf, pass) =>
  pbkdf2Sync(
    Buffer.from(pass.normalize("NFC"), "utf8"),
    buf.subarray(32, 48),
    buf.readInt32LE(28),
    32,
    "sha256",
  );
const unwrapA = (buf, pass = PASS) =>
  unwrap(buf.subarray(WRAP_A, WRAP_A + WRAP), passBase(buf, pass));
const unwrapB = (buf, master) =>
  unwrap(buf.subarray(WRAP_B, WRAP_B + WRAP), hmac(master, "PlugPass vault wrap v1"));

// Node opens the test drive's key file itself (this PC's half via DPAPI, from the test home only)
// to get the master secret wrap B is made with.
function nodeMaster(root, pin = PIN, pcHome = home) {
  const kf = readFileSync(keyPath(root));
  const keyId = kf.subarray(16, 32).toString("hex");
  const r = spawnSync(
    "powershell",
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect(" +
        "[IO.File]::ReadAllBytes($env:PP_FILE), [Text.Encoding]::ASCII.GetBytes('PlugPass PC secret v1'), 'CurrentUser'))",
    ],
    { env: { ...process.env, PP_FILE: join(pcHome, "keys", `${keyId}.pcsecret`) } },
  );
  assert.equal(r.status, 0, r.stderr.toString());
  const pcSecret = Buffer.from(r.stdout.toString().trim(), "base64");
  const pinKey = pbkdf2Sync(
    Buffer.from(pin.normalize("NFC"), "utf8"),
    kf.subarray(32, 48),
    kf.readInt32LE(12),
    32,
    "sha256",
  );
  const k = hmac(pcSecret, pinKey);
  const d = createDecipheriv(
    "aes-256-cbc",
    hmac(k, "PlugPass key file enc v1"),
    kf.subarray(48, 64),
  );
  const plain = Buffer.concat([d.update(kf.subarray(64, kf.length - 32)), d.final()]);
  return Buffer.from(JSON.parse(plain.toString("utf8")).master, "base64url");
}

let driveCount = 0;
// A fake drive with a PlugPass key (the vault records its key ID).
function newDrive() {
  const root = join(out, `drive${++driveCount}`);
  mkdirSync(root, { recursive: true });
  const r = cli(["create-key", root], [PIN, PIN]);
  assert.equal(r.code, 0, r.err);
  return root;
}

// A drive with a new vault (PIN + passphrase); Node unwraps V from wrap A itself.
function newVault() {
  const root = newDrive();
  const r = cli(["vault-create", root], [PIN, PASS]);
  assert.equal(r.code, 0, r.err);
  return { root, v: unwrapA(readFileSync(vaultPath(root))) };
}

const list = (root, v) => cli(["vault-list", root], [vk(v)]);
const entriesOf = (r) => {
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out).entries;
};

function add(root, v, origin, username, password) {
  const r = cli(["vault-add", root], [vk(v), origin, username, password]);
  if (password.length >= 4) {
    assert.ok(!r.out.includes(password) && !r.err.includes(password), "password printed");
  }
  return r;
}

// Node's own reading of a vault file: checks the MAC, then decrypts.
function nodeRead(buf, v) {
  const { enc, mac } = keysFor(v);
  const body = buf.subarray(0, buf.length - MAC);
  assert.deepEqual(hmac(mac, body), buf.subarray(buf.length - MAC), "MAC");
  const iv = buf.subarray(HEADER, HEADER + IV);
  const d = createDecipheriv("aes-256-cbc", enc, iv);
  const plain = Buffer.concat([d.update(buf.subarray(HEADER + IV, buf.length - MAC)), d.final()]);
  return JSON.parse(plain.toString("utf8"));
}

// Node writing a vault the helper should read: header fields as given, entries JSON encrypted
// under V, MAC over everything before it.
function nodeWrite(root, v, doc, { header } = {}) {
  const h = header ? Buffer.from(header) : Buffer.alloc(HEADER);
  if (!header) {
    h.write("PPVAULT1", 0, "ascii");
    h[8] = 1;
    readFileSync(keyPath(root)).copy(h, 12, 16, 32);
    h.writeInt32LE(600000, 28);
    randomBytes(16).copy(h, 32);
  }
  const { enc, mac } = keysFor(v);
  const iv = randomBytes(16);
  const c = createCipheriv("aes-256-cbc", enc, iv);
  const plain = Buffer.from(typeof doc === "string" ? doc : JSON.stringify(doc), "utf8");
  const ct = Buffer.concat([c.update(plain), c.final()]);
  const body = Buffer.concat([h, iv, ct]);
  const file = Buffer.concat([body, hmac(mac, body)]);
  writeFileSync(vaultPath(root), file);
  return file;
}

const entry = (i, extra = {}) => ({
  id: `id${i}`,
  origin: `https://site${i}.example`,
  username: `user${i}`,
  password: `pw-${i}`,
  created: "2026-11-28T00:00:00Z",
  updated: "2026-11-28T00:00:00Z",
  ...extra,
});

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("a drive with no vault has no saved logins", () => {
  const root = newDrive();
  const r = list(root, randomBytes(32));
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), { vault: false, entries: [] });
  assert.ok(!existsSync(vaultPath(root)), "reading must not create a vault");
});

test("round trip: create, add, update, delete, list", () => {
  const { root, v } = newVault();
  assert.deepEqual(entriesOf(list(root, v)), []);

  const a = add(root, v, "https://github.com", "alice", "s3cret-ä-1");
  assert.equal(a.code, 0, a.err);
  const idA = a.out.match(/^Saved login ([0-9a-f]{32})\r?$/m)[1];
  const b = add(root, v, "https://example.com:8443", "bob", "pw-bob");
  assert.equal(b.code, 0, b.err);
  const idB = b.out.match(/^Saved login ([0-9a-f]{32})\r?$/m)[1];

  let entries = entriesOf(list(root, v));
  assert.equal(entries.length, 2);
  assert.deepEqual(
    entries.map((e) => [e.id, e.origin, e.username, e.password]),
    [
      [idA, "https://github.com", "alice", "s3cret-ä-1"],
      [idB, "https://example.com:8443", "bob", "pw-bob"],
    ],
  );
  for (const e of entries) {
    assert.match(e.created, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    assert.equal(e.updated, e.created);
  }

  const u = cli(["vault-update", root], [vk(v), idA, "https://github.com", "alice2", "new-pw"]);
  assert.equal(u.code, 0, u.err);
  const d = cli(["vault-delete", root], [vk(v), idB]);
  assert.equal(d.code, 0, d.err);
  entries = entriesOf(list(root, v));
  assert.deepEqual(
    entries.map((e) => [e.id, e.username, e.password]),
    [[idA, "alice2", "new-pw"]],
  );

  assert.equal(cli(["vault-delete", root], [vk(v), idB]).code, 7, "unknown id");
  assert.equal(cli(["vault-update", root], [vk(v), idB, "https://a.example", "x", "y"]).code, 7);
});

test("adding checks the fields and refuses duplicates", () => {
  const { root, v } = newVault();
  const long = "x".repeat(1025);
  for (const [origin, user, pw] of [
    ["http://example.com", "u", "p"], // not https
    ["https://example.com/login", "u", "p"], // has a path
    ["https://example.com", "", "p"],
    ["https://example.com", "u", ""],
    ["https://example.com", long, "p"],
    ["https://example.com", "u", long],
  ]) {
    const r = add(root, v, origin, user, pw);
    assert.equal(r.code, 7, `${origin} ${user.length} ${pw.length}: ${r.err}`);
  }
  assert.equal(add(root, v, "https://example.com", "u", "x".repeat(1024)).code, 0);
  assert.equal(add(root, v, "https://example.com", "u", "other").code, 7, "duplicate");
  assert.equal(entriesOf(list(root, v)).length, 1);
});

test("Node's crypto reads what the helper wrote", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-ä€-1").code, 0);
  const buf = readFileSync(vaultPath(root));
  assert.equal(buf.subarray(0, 8).toString("ascii"), "PPVAULT1");
  assert.equal(buf[8], 1, "format version");
  assert.deepEqual([...buf.subarray(9, 12)], [0, 0, 0], "reserved");
  assert.deepEqual(buf.subarray(12, 28), readFileSync(keyPath(root)).subarray(16, 32), "key ID");
  assert.ok(buf.readInt32LE(28) >= 600000, "PBKDF2 iterations");
  assert.equal((buf.length - HEADER - IV - MAC) % 16, 0);
  const doc = nodeRead(buf, v);
  assert.equal(doc.version, 1);
  assert.match(doc.vaultId, /^[0-9a-f]{32}$/);
  assert.equal(doc.generation, 2, "created (1), then one login added (2)");
  assert.equal(doc.entries.length, 1);
  assert.equal(doc.entries[0].password, "pw-ä€-1");
  assert.equal(doc.entries[0].origin, "https://github.com");
  // V itself and the password never appear in the file.
  assert.equal(buf.indexOf(v), -1);
  assert.equal(buf.indexOf(Buffer.from("pw-ä€-1")), -1);

  // A second save uses a fresh IV.
  assert.equal(add(root, v, "https://github.com", "bob", "pw-2").code, 0);
  const again = readFileSync(vaultPath(root));
  assert.notDeepEqual(again.subarray(HEADER, HEADER + IV), buf.subarray(HEADER, HEADER + IV));
});

test("the helper reads a vault Node wrote", () => {
  const { root, v } = newVault();
  nodeWrite(root, v, { version: 1, entries: [entry(1), entry(2)] });
  const entries = entriesOf(list(root, v));
  assert.deepEqual(
    entries.map((e) => e.id),
    ["id1", "id2"],
  );
  assert.equal(entries[1].password, "pw-2");
});

test("tampering with any byte region is refused, and nothing is changed", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-tamper").code, 0);
  rmSync(bakPath(root)); // only the main file: no backup to fall back to
  const good = readFileSync(vaultPath(root));
  const regions = {
    magic: 0,
    version: 8,
    reserved: 10,
    keyId: 20,
    iterations: 29,
    salt: 40,
    wrapA: 100,
    wrapB: 200,
    iv: 245,
    ciphertext: HEADER + IV + 3,
    lastCipherBlock: good.length - MAC - 1,
    mac: good.length - 1,
  };
  for (const [name, offset] of Object.entries(regions)) {
    const bad = Buffer.from(good);
    bad[offset] ^= 0x01;
    writeFileSync(vaultPath(root), bad);
    const r = list(root, v);
    assert.notEqual(r.code, 0, `${name} tampered but accepted`);
    assert.ok(!r.out.includes("pw-tamper"), `${name}: password shown`);
    assert.deepEqual(readFileSync(vaultPath(root)), bad, `${name}: file changed`);
    const w = add(root, v, "https://other.example", "x", "y");
    assert.notEqual(w.code, 0, `${name}: wrote over a damaged vault`);
    assert.deepEqual(readFileSync(vaultPath(root)), bad, `${name}: file changed by a write`);
  }
  writeFileSync(vaultPath(root), good);
  assert.equal(entriesOf(list(root, v)).length, 1);
  // The wrong vault key is refused like a damaged file.
  assert.equal(list(root, randomBytes(32)).code, 6);
});

test("an unknown format version is refused with a clear message", () => {
  const { root, v } = newVault();
  for (const version of [0, 2, 255]) {
    const buf = readFileSync(vaultPath(root));
    buf[8] = version;
    writeFileSync(vaultPath(root), buf);
    const r = list(root, v);
    assert.equal(r.code, 6);
    assert.ok(r.err.includes(`format version ${version},`), r.err);
    assert.match(r.err, /Update PlugPass/);
  }
});

test("truncated and oversized files are refused", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw").code, 0);
  rmSync(bakPath(root)); // only the main file: no backup to fall back to
  const good = readFileSync(vaultPath(root));
  for (const n of [0, 5, 8, 100, HEADER, HEADER + IV + MAC, good.length - 16, good.length - 1]) {
    writeFileSync(vaultPath(root), good.subarray(0, n));
    const r = list(root, v);
    assert.equal(r.code, 6, `truncated to ${n}: ${r.err}`);
  }
  // Too big: refused from its size alone, before it is read.
  const big = Buffer.alloc(MAX_FILE + 16);
  good.copy(big, 0, 0, HEADER);
  writeFileSync(vaultPath(root), big);
  assert.equal(list(root, v).code, 6);
});

test("planted contents are refused even with a valid MAC", () => {
  const { root, v } = newVault();
  const cases = {
    "inner version": { version: 2, entries: [] },
    "no entries": { version: 1 },
    "entries not a list": { version: 1, entries: {} },
    "missing password": { version: 1, entries: [{ ...entry(1), password: undefined }] },
    "number field": { version: 1, entries: [entry(1, { username: 5 })] },
    "field too long": { version: 1, entries: [entry(1, { password: "x".repeat(1025) })] },
    "duplicate id": { version: 1, entries: [entry(1), entry(1)] },
    "too many entries": { version: 1, entries: Array.from({ length: 5001 }, (_, i) => entry(i)) },
    "not JSON": "not json",
  };
  for (const [name, doc] of Object.entries(cases)) {
    nodeWrite(root, v, doc);
    const r = list(root, v);
    assert.equal(r.code, 6, `${name}: ${r.err}`);
  }
  // Iterations out of range are refused from the header.
  const h = Buffer.alloc(HEADER);
  h.write("PPVAULT1", 0, "ascii");
  h[8] = 1;
  for (const it of [1000, 5000001]) {
    h.writeInt32LE(it, 28);
    nodeWrite(root, v, { version: 1, entries: [] }, { header: h });
    assert.equal(list(root, v).code, 6, `iterations ${it}`);
  }
});

test("a full vault (5000 logins) refuses another", () => {
  const { root, v } = newVault();
  nodeWrite(root, v, { version: 1, entries: Array.from({ length: 5000 }, (_, i) => entry(i)) });
  assert.equal(entriesOf(list(root, v)).length, 5000);
  const r = add(root, v, "https://new.example", "u", "p");
  assert.equal(r.code, 7, r.err);
  assert.match(r.err, /5000/);
});

test("creating refuses to overwrite a vault, and needs the drive's key", () => {
  const { root, v } = newVault();
  const before = readFileSync(vaultPath(root));
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 7);
  assert.deepEqual(readFileSync(vaultPath(root)), before);
  assert.equal(entriesOf(list(root, v)).length, 0);

  const bare = join(out, "no-key");
  mkdirSync(bare, { recursive: true });
  assert.equal(cli(["vault-create", bare], [PIN, PASS]).code, 6);
  assert.ok(!existsSync(vaultPath(bare)));

  const fresh = newDrive();
  assert.equal(cli(["vault-create", fresh], ["wrong-pin-1", PASS]).code, 3, "wrong PIN");
  assert.equal(cli(["vault-create", fresh], [PIN, PASS], exe, otherPc).code, 5, "another PC");
  for (const bad of ["", "short pass", "x".repeat(1025), "tab\there passphrase"]) {
    assert.equal(
      cli(["vault-create", fresh], [PIN, bad]).code,
      7,
      `passphrase ${JSON.stringify(bad)}`,
    );
  }
  assert.ok(!existsSync(vaultPath(fresh)));
  assert.equal(cli(["vault-list", root], ["not-hex"]).code, 7, "bad unlock input");
});

const open = (root, how, pcHome = home) => cli(["vault-list", root], [how], exe, pcHome);

test("the PIN opens the vault on this PC; on another PC only the passphrase does", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-wraps-1").code, 0);
  for (const how of [`pin:${PIN}`, `passphrase:${PASS}`]) {
    const entries = entriesOf(open(root, how));
    assert.equal(entries[0].password, "pw-wraps-1", how);
  }
  assert.equal(open(root, "passphrase:not the passphrase").code, 3, "wrong passphrase");
  assert.equal(open(root, `passphrase:${PASS.normalize("NFD")}`).code, 0, "normalized (NFC)");
  assert.equal(open(root, "pin:wrong-pin-1").code, 3, "wrong PIN");

  mkdirSync(otherPc, { recursive: true });
  assert.equal(open(root, `pin:${PIN}`, otherPc).code, 5, "PIN on another PC");
  assert.equal(entriesOf(open(root, `passphrase:${PASS}`, otherPc))[0].username, "alice");
  // Writing works with the passphrase too, and the PIN still opens it afterwards.
  const r = cli(
    ["vault-add", root],
    [`passphrase:${PASS}`, "https://b.example", "bob", "pw-b"],
    exe,
    otherPc,
  );
  assert.equal(r.code, 0, r.err);
  assert.equal(entriesOf(open(root, `pin:${PIN}`)).length, 2);
});

test("Node unwraps both wraps to the same vault key", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-node-wraps").code, 0);
  const buf = readFileSync(vaultPath(root));
  const fromB = unwrapB(buf, nodeMaster(root));
  assert.deepEqual(fromB, v);
  assert.equal(nodeRead(buf, fromB).entries[0].password, "pw-node-wraps");
  assert.notDeepEqual(buf.subarray(WRAP_A, WRAP_A + 16), buf.subarray(WRAP_B, WRAP_B + 16), "IVs");
  // Neither V nor the master secret appears in the file.
  assert.equal(buf.indexOf(v), -1);
  assert.equal(buf.indexOf(nodeMaster(root)), -1);
});

test("the passphrase never appears in the file or the output", () => {
  const root = newDrive();
  const outputs = [cli(["vault-create", root], [PIN, PASS])];
  outputs.push(open(root, `passphrase:${PASS}`));
  outputs.push(open(root, "passphrase:wrong passphrase here"));
  outputs.push(cli(["vault-passphrase", root], [`passphrase:${PASS}`, `${PASS} two`]));
  for (const r of outputs) {
    assert.ok(!r.out.includes("pässphrase") && !r.err.includes("pässphrase"), r.out + r.err);
  }
  const buf = readFileSync(vaultPath(root));
  for (const enc of ["utf8", "utf16le", "latin1"]) {
    assert.equal(buf.indexOf(Buffer.from("pässphrase", enc)), -1, enc);
  }
});

test("changing the passphrase (opened with the PIN) makes a new vault key and both wraps", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-change").code, 0);
  const before = readFileSync(vaultPath(root));
  const NEW = "a brand new passphrase";
  assert.equal(cli(["vault-passphrase", root], [`pin:${PIN}`, "too short"]).code, 7);
  assert.deepEqual(readFileSync(vaultPath(root)), before, "a refused passphrase changes nothing");
  const r = cli(["vault-passphrase", root], [`pin:${PIN}`, NEW]);
  assert.equal(r.code, 0, r.err);
  const after = readFileSync(vaultPath(root));
  assert.deepEqual(
    after.subarray(0, 32),
    before.subarray(0, 32),
    "magic, version, key ID, iterations",
  );
  assert.notDeepEqual(after.subarray(32, 48), before.subarray(32, 48), "new salt");
  assert.notDeepEqual(
    after.subarray(WRAP_A, WRAP_A + WRAP),
    before.subarray(WRAP_A, WRAP_A + WRAP),
  );
  assert.notDeepEqual(
    after.subarray(WRAP_B, WRAP_B + WRAP),
    before.subarray(WRAP_B, WRAP_B + WRAP),
    "wrap B",
  );
  const v2 = unwrapA(after, NEW);
  assert.notDeepEqual(v2, v, "a new vault key");
  assert.deepEqual(unwrapB(after, nodeMaster(root)), v2, "wrap B holds the new key");
  assert.equal(nodeRead(after, v2).entries[0].password, "pw-change");
  assert.equal(open(root, `passphrase:${PASS}`).code, 3, "old passphrase");
  assert.equal(entriesOf(open(root, `passphrase:${NEW}`))[0].password, "pw-change");
  assert.equal(entriesOf(open(root, `pin:${PIN}`)).length, 1);
});

test("after the key file is wiped the passphrase still opens it, and a new key can be linked", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://github.com", "alice", "pw-wiped").code, 0);
  for (let i = 1; i <= 8; i++) cli(["unlock-check", root], [`wrong-pin-${i}`]);
  assert.ok(!existsSync(keyPath(root)), "8 wrong PINs wipe the key file");
  assert.ok(existsSync(vaultPath(root)), "the vault stays");
  assert.notEqual(open(root, `pin:${PIN}`).code, 0);
  assert.equal(entriesOf(open(root, `passphrase:${PASS}`))[0].password, "pw-wiped");

  // A new key (new PIN) on the same drive isn't linked yet: its master didn't make wrap B.
  const PIN2 = "new-pin-after-wipe";
  assert.equal(cli(["create-key", root], [PIN2, PIN2]).code, 0);
  const notLinked = open(root, `pin:${PIN2}`);
  assert.equal(notLinked.code, 5, notLinked.err);
  assert.match(notLinked.err, /passphrase/);

  const before = readFileSync(vaultPath(root));
  assert.equal(cli(["vault-link", root], ["passphrase:wrong passphrase!", PIN2]).code, 3);
  const r = cli(["vault-link", root], [`passphrase:${PASS}`, PIN2]);
  assert.equal(r.code, 0, r.err);
  const after = readFileSync(vaultPath(root));
  assert.deepEqual(after.subarray(0, 12), before.subarray(0, 12));
  assert.deepEqual(
    after.subarray(12, 28),
    readFileSync(keyPath(root)).subarray(16, 32),
    "new key ID",
  );
  assert.notDeepEqual(after.subarray(12, 28), before.subarray(12, 28));
  assert.deepEqual(
    after.subarray(28, WRAP_B),
    before.subarray(28, WRAP_B),
    "iterations, salt, wrap A",
  );
  assert.notDeepEqual(
    after.subarray(WRAP_B, WRAP_B + WRAP),
    before.subarray(WRAP_B, WRAP_B + WRAP),
  );
  assert.deepEqual(unwrapB(after, nodeMaster(root, PIN2)), v);
  assert.equal(entriesOf(open(root, `pin:${PIN2}`))[0].password, "pw-wiped");
});

test("a vault without wrap B, or with a damaged wrap, is refused", () => {
  const { root, v } = newVault();
  const good = readFileSync(vaultPath(root));
  // Node writes a valid vault whose wrap B is all zero ("none"): the PIN can't open it.
  const h = Buffer.from(good.subarray(0, HEADER));
  h.fill(0, WRAP_B, WRAP_B + WRAP);
  nodeWrite(root, v, { version: 1, entries: [] }, { header: h });
  assert.equal(open(root, `pin:${PIN}`).code, 5);
  assert.equal(open(root, `passphrase:${PASS}`).code, 0);

  for (const offset of [
    WRAP_A + 5,
    WRAP_A + 40,
    WRAP_A + 90,
    WRAP_B + 5,
    WRAP_B + 40,
    WRAP_B + 90,
  ]) {
    const bad = Buffer.from(good);
    bad[offset] ^= 0x01;
    writeFileSync(vaultPath(root), bad);
    for (const how of [`pin:${PIN}`, `passphrase:${PASS}`]) {
      const r = open(root, how);
      assert.notEqual(r.code, 0, `byte ${offset} tampered, opened with ${how.split(":")[0]}`);
    }
  }
});

test("the real build has no vault-* test commands", () => {
  const root = newDrive();
  for (const cmd of [
    "vault-create",
    "vault-list",
    "vault-add",
    "vault-update",
    "vault-delete",
    "vault-passphrase",
    "vault-link",
  ]) {
    assert.equal(cli([cmd, root], [vk(randomBytes(32))], realExe).code, 2, cmd);
  }
  assert.ok(!existsSync(vaultPath(root)));
});

// Phase 7 task 3: safe writes and damaged vaults.

const usernames = (r) => entriesOf(r).map((e) => e.username);
const NOTICE = /backup copy/;

test("a write cut off at any point leaves the old or the new logins, never neither", () => {
  // Where the test build kills the process during a save, as if the drive were pulled out.
  const points = {
    "temp-partial": { names: ["a"], notice: false },
    "temp-written": { names: ["a"], notice: false },
    "backup-made": { names: ["a"], notice: true }, // main moved away: the backup has the old logins
    saved: { names: ["a", "b"], notice: false },
  };
  for (const [point, expected] of Object.entries(points)) {
    const { root, v } = newVault();
    assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
    const cut = cli(["vault-add", root], [vk(v), "https://b.example", "b", "pw-b"], exe, home, {
      PLUGPASS_TEST_CUT_WRITE: point,
    });
    assert.equal(cut.code, 99, `${point}: ${cut.err}`);
    for (const how of [vk(v), `passphrase:${PASS}`, `pin:${PIN}`]) {
      const r = open(root, how);
      assert.deepEqual(usernames(r), expected.names, `${point}, ${how.split(":")[0]}`);
      assert.equal(NOTICE.test(r.err), expected.notice, `${point} notice: ${r.err}`);
    }
    // The next save works, keeps what was there and clears the notice.
    assert.equal(add(root, v, "https://c.example", "c", "pw-c").code, 0, point);
    const r = open(root, `pin:${PIN}`);
    assert.deepEqual(usernames(r), [...expected.names, "c"], point);
    assert.ok(!NOTICE.test(r.err), `${point}: notice after a good save`);
    assert.ok(!existsSync(tmpPath(root)), `${point}: temp file left`);
  }
});

test("opening a good main file removes the temp file a cut-off save left; a fallback keeps it", () => {
  // Found in the owner's test: a drive pulled during a save keeps its .tmp, as the clean-up can't
  // reach a pulled drive.
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const cut = cli(["vault-add", root], [vk(v), "https://b.example", "b", "pw-b"], exe, home, {
    PLUGPASS_TEST_CUT_WRITE: "temp-written",
  });
  assert.equal(cut.code, 99, cut.err);
  assert.ok(existsSync(tmpPath(root)), "the cut left a temp file");
  const main = readFileSync(vaultPath(root));
  const r = open(root, `pin:${PIN}`);
  assert.deepEqual(usernames(r), ["a"]);
  assert.ok(!existsSync(tmpPath(root)), "temp file removed");
  assert.deepEqual(readFileSync(vaultPath(root)), main, "main file untouched");

  // Opened from the backup (main damaged): the temp file may be the last good copy, so it stays.
  const { root: root2, v: v2 } = newVault();
  assert.equal(add(root2, v2, "https://a.example", "a", "pw-a").code, 0);
  const cut2 = cli(["vault-add", root2], [vk(v2), "https://b.example", "b", "pw-b"], exe, home, {
    PLUGPASS_TEST_CUT_WRITE: "backup-made",
  });
  assert.equal(cut2.code, 99, cut2.err);
  const r2 = open(root2, `pin:${PIN}`);
  assert.match(r2.err, NOTICE);
  assert.ok(existsSync(tmpPath(root2)), "temp file kept after a fallback");
});

test("a damaged main file falls back to the backup, with a notice", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 0);
  const good = readFileSync(vaultPath(root));
  const bak = readFileSync(bakPath(root));
  assert.deepEqual(
    nodeRead(bak, v).entries.map((e) => e.username),
    ["a"],
    "backup = previous save",
  );
  const damages = {
    truncated: good.subarray(0, 100),
    "bit flip": Buffer.from(good).fill(good[HEADER + IV] ^ 1, HEADER + IV, HEADER + IV + 1),
    zeroed: Buffer.alloc(good.length),
    empty: Buffer.alloc(0),
  };
  for (const [name, bad] of Object.entries(damages)) {
    writeFileSync(vaultPath(root), bad);
    for (const how of [`pin:${PIN}`, `passphrase:${PASS}`]) {
      const r = open(root, how);
      assert.deepEqual(usernames(r), ["a"], `${name}, ${how.split(":")[0]}`);
      assert.match(r.err, NOTICE, name);
    }
  }
  // Saving replaces the damaged main file and keeps the good backup as it is.
  assert.equal(add(root, v, "https://c.example", "c", "pw-c").code, 0);
  assert.deepEqual(readFileSync(bakPath(root)), bak, "backup untouched");
  const r = open(root, `pin:${PIN}`);
  assert.deepEqual(usernames(r), ["a", "c"]);
  assert.ok(!NOTICE.test(r.err));
});

test("both files damaged: a clear error, and nothing is overwritten", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 0);
  for (const [main, bak] of [
    [Buffer.alloc(300), Buffer.alloc(300)],
    [null, Buffer.from("PPVAULT1 not really")],
  ]) {
    if (main) writeFileSync(vaultPath(root), main);
    else rmSync(vaultPath(root), { force: true });
    writeFileSync(bakPath(root), bak);
    const r = open(root, `pin:${PIN}`);
    assert.equal(r.code, 6, r.err);
    assert.match(r.err, /damaged/);
    const w = add(root, v, "https://c.example", "c", "pw-c");
    assert.notEqual(w.code, 0);
    assert.equal(existsSync(vaultPath(root)), main !== null);
    if (main) assert.deepEqual(readFileSync(vaultPath(root)), main);
    assert.deepEqual(readFileSync(bakPath(root)), bak);
    assert.ok(!existsSync(tmpPath(root)));
  }
});

test("a newer-version main file is not replaced by the older backup", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const buf = readFileSync(vaultPath(root));
  buf[8] = 2;
  writeFileSync(vaultPath(root), buf);
  const r = open(root, `pin:${PIN}`);
  assert.equal(r.code, 6);
  assert.match(r.err, /format version 2,/);
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 6);
  assert.deepEqual(readFileSync(vaultPath(root)), buf);
});

test("a save that doesn't read back correctly changes nothing", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const main = readFileSync(vaultPath(root));
  const bak = readFileSync(bakPath(root));
  const r = cli(["vault-add", root], [vk(v), "https://b.example", "b", "pw-b"], exe, home, {
    PLUGPASS_TEST_CORRUPT_TEMP: "1",
  });
  assert.equal(r.code, 6, r.err);
  assert.match(r.err, /read back/);
  assert.deepEqual(readFileSync(vaultPath(root)), main);
  assert.deepEqual(readFileSync(bakPath(root)), bak);
  assert.ok(!existsSync(tmpPath(root)));
  assert.deepEqual(usernames(open(root, vk(v))), ["a"]);
});

test("changing the passphrase re-wraps the backup too", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const NEW = "the passphrase after the change";
  assert.equal(cli(["vault-passphrase", root], [`pin:${PIN}`, NEW]).code, 0);
  const bak = readFileSync(bakPath(root));
  assert.ok(!opensWith(bak, PASS), "old passphrase opens the backup");
  assert.deepEqual(unwrapA(bak, NEW), unwrapA(readFileSync(vaultPath(root)), NEW));
  assert.notDeepEqual(unwrapA(bak, NEW), v);
});

// Review fixes (checkpoint A).

const opensWith = (buf, pass) => {
  try {
    unwrapA(buf, pass);
    return true;
  } catch {
    return false;
  }
};

test("an old copy and the old passphrase can't read anything saved after a change", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const oldCopy = readFileSync(vaultPath(root));
  const NEW = "the passphrase after the change";
  assert.equal(cli(["vault-passphrase", root], [`pin:${PIN}`, NEW]).code, 0);
  assert.equal(
    add(root, unwrapA(readFileSync(vaultPath(root)), NEW), "https://b.example", "b", "pw-secret-b")
      .code,
    0,
  );
  const now = readFileSync(vaultPath(root));
  const oldV = unwrapA(oldCopy, PASS); // what someone with the old copy and passphrase gets
  assert.throws(() => nodeRead(now, oldV), /MAC/);
  assert.equal(open(root, vk(oldV)).code, 6, "the old vault key opens nothing");
});

test("a passphrase change opened with the passphrase unlinks the PIN until the key is linked again", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const NEW = "changed on another PC";
  mkdirSync(otherPc, { recursive: true });
  const r = cli(["vault-passphrase", root], [`passphrase:${PASS}`, NEW], exe, otherPc);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /linked/);
  const buf = readFileSync(vaultPath(root));
  assert.ok(
    buf.subarray(WRAP_B, WRAP_B + WRAP).every((b) => b === 0),
    "wrap B cleared",
  );
  assert.equal(open(root, `pin:${PIN}`).code, 5, "PIN no longer opens it");
  assert.equal(entriesOf(open(root, `passphrase:${NEW}`))[0].username, "a");
  assert.equal(cli(["vault-link", root], [`passphrase:${NEW}`, PIN]).code, 0);
  assert.equal(entriesOf(open(root, `pin:${PIN}`))[0].username, "a");
});

test("a cut-off passphrase change never leaves the old and new passphrase both working", () => {
  const NEW = "the passphrase after the change";
  for (const point of ["temp-written", "rewrap-backup", "saved"]) {
    const { root, v } = newVault();
    assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
    const cut = cli(["vault-passphrase", root], [`pin:${PIN}`, NEW], exe, home, {
      PLUGPASS_TEST_CUT_WRITE: point,
    });
    assert.equal(cut.code, 99, `${point}: ${cut.err}`);
    // The next open evens the files out; then exactly one passphrase opens them, both of them.
    assert.deepEqual(usernames(open(root, `pin:${PIN}`)), ["a"], point);
    const main = readFileSync(vaultPath(root));
    const bak = readFileSync(bakPath(root));
    const working = [PASS, NEW].filter((p) => opensWith(main, p));
    assert.equal(working.length, 1, `${point}: ${working}`);
    assert.deepEqual(
      [PASS, NEW].filter((p) => opensWith(bak, p)),
      working,
      `${point}: backup differs`,
    );
  }
});

test("a damaged wrap A or salt in the main file: the passphrase opens the backup", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 0);
  const good = readFileSync(vaultPath(root));
  for (const offset of [40, WRAP_A + 3, WRAP_A + 90]) {
    const bad = Buffer.from(good);
    bad[offset] ^= 0x01;
    writeFileSync(vaultPath(root), bad);
    const r = open(root, `passphrase:${PASS}`);
    assert.deepEqual(usernames(r), ["a"], `byte ${offset}`);
    assert.match(r.err, NOTICE);
  }
  writeFileSync(vaultPath(root), good);
  assert.equal(
    open(root, "passphrase:not the right one at all").code,
    3,
    "still a wrong passphrase",
  );
});

test("when the main file and the backup are unusable, a complete temp file is used", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const good = readFileSync(vaultPath(root));
  writeFileSync(tmpPath(root), good);
  writeFileSync(vaultPath(root), Buffer.alloc(400));
  writeFileSync(bakPath(root), Buffer.alloc(400));
  const r = open(root, `pin:${PIN}`);
  assert.deepEqual(usernames(r), ["a"]);
  assert.match(r.err, NOTICE);
  // A temp file that doesn't verify is never used.
  const bad = Buffer.from(good);
  bad[HEADER + IV] ^= 1;
  writeFileSync(tmpPath(root), bad);
  assert.equal(open(root, `pin:${PIN}`).code, 6);
});

test("an older copy put back on the drive is noticed on this PC", () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  const older = readFileSync(vaultPath(root));
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 0);
  assert.equal(add(root, v, "https://c.example", "c", "pw-c").code, 0);
  const bak = readFileSync(bakPath(root));
  writeFileSync(vaultPath(root), older);
  const r = open(root, `pin:${PIN}`);
  assert.deepEqual(usernames(r), ["a"]);
  assert.match(r.err, /older than the ones this PC opened before/);
  assert.deepEqual(
    readFileSync(bakPath(root)),
    bak,
    "a rolled-back vault doesn't touch the backup",
  );
  mkdirSync(otherPc, { recursive: true });
  assert.ok(!/older/.test(open(root, `passphrase:${PASS}`, otherPc).err), "another PC can't tell");
  // Saving it makes it the current one: no more warning.
  assert.equal(add(root, v, "https://d.example", "d", "pw-d").code, 0);
  const after = open(root, `pin:${PIN}`);
  assert.deepEqual(usernames(after), ["a", "d"]);
  assert.ok(!/older/.test(after.err), after.err);
  // The counter is in the encrypted, MACed contents.
  const doc = nodeRead(readFileSync(vaultPath(root)), v);
  assert.match(doc.vaultId, /^[0-9a-f]{32}$/);
  assert.ok(doc.generation > nodeRead(older, v).generation);
});

// Starts a vault command that opens the vault, then waits (outside the key lock) before writing,
// like a Saved logins window left open. Resolves once it has opened, and again when it exits.
function slowWriter(args, lines, waitMs) {
  const p = spawn(exe, args, {
    env: {
      ...process.env,
      PLUGPASS_HOME: home,
      PLUGPASS_TEST_WAIT_BEFORE_WRITE_MS: String(waitMs),
    },
  });
  let err = "";
  const opened = new Promise((resolve) =>
    p.stderr.on("data", (d) => {
      err += d;
      if (err.includes("test: waiting before write")) resolve();
    }),
  );
  const done = new Promise((resolve) => p.on("exit", (code) => resolve({ code, err })));
  p.stdin.end(lines.map((l) => `${l}\r\n`).join(""));
  return { opened, done };
}

test("two writers at once: neither change is lost", async () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  assert.equal(add(root, v, "https://gone.example", "gone", "pw-gone").code, 0);
  const goneId = entriesOf(open(root, vk(v))).find((e) => e.username === "gone").id;

  const slow = slowWriter(
    ["vault-add", root],
    [vk(v), "https://slow.example", "slow", "pw-slow"],
    4000,
  );
  await slow.opened;
  // While the slow writer has the vault open, another one adds and deletes (it isn't blocked).
  const started = Date.now();
  assert.equal(add(root, v, "https://fast.example", "fast", "pw-fast").code, 0);
  assert.equal(cli(["vault-delete", root], [vk(v), goneId]).code, 0);
  assert.ok(Date.now() - started < 3500, "the open vault held the key lock");
  const r = await slow.done;
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(usernames(open(root, vk(v))).sort(), ["a", "fast", "slow"]);

  // A slow edit of a login another writer deleted meanwhile is refused, not brought back.
  const id = entriesOf(open(root, vk(v))).find((e) => e.username === "fast").id;
  const edit = slowWriter(
    ["vault-update", root],
    [vk(v), id, "https://fast.example", "fast", "pw-new"],
    3000,
  );
  await edit.opened;
  assert.equal(cli(["vault-delete", root], [vk(v), id]).code, 0);
  assert.equal((await edit.done).code, 7);
  assert.deepEqual(usernames(open(root, vk(v))).sort(), ["a", "slow"]);
});

test("a main file damaged while a writer has the vault open: that writer saves nothing", async () => {
  const { root, v } = newVault();
  assert.equal(add(root, v, "https://a.example", "a", "pw-a").code, 0);
  assert.equal(add(root, v, "https://b.example", "b", "pw-b").code, 0);
  const slow = slowWriter(
    ["vault-add", root],
    [vk(v), "https://slow.example", "slow", "pw-slow"],
    3000,
  );
  await slow.opened;
  const damaged = Buffer.alloc(400);
  writeFileSync(vaultPath(root), damaged);
  const bak = readFileSync(bakPath(root));
  const r = await slow.done;
  assert.equal(r.code, 6, r.err);
  assert.match(r.err, /since they were opened/);
  assert.deepEqual(readFileSync(vaultPath(root)), damaged);
  assert.deepEqual(readFileSync(bakPath(root)), bak);
});
