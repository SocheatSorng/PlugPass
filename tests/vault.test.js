// The vault on the drive (phase 7), format v1: PlugPass\plugpass.ppvault. Node runs the test build's
// vault-* commands (given the vault key V on stdin, as a test stand-in for the wraps of task 2) and
// checks the file independently with Node's own crypto, both ways: it decrypts what the helper wrote
// and writes vaults the helper must read or refuse. A folder under tests/out stands in for the drive;
// all logins are fake.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-vault", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";

// Format v1 layout (docs/phase7-plan.md).
const HEADER = 240;
const IV = 16;
const MAC = 32;
const MAX_FILE = 8 * 1024 * 1024;

const vaultPath = (root) => join(root, "PlugPass", "plugpass.ppvault");
const keyPath = (root) => join(root, "PlugPass", "plugpass.ppkey");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const keysFor = (v) => ({
  enc: hmac(v, "PlugPass vault enc v1"),
  mac: hmac(v, "PlugPass vault mac v1"),
});

function cli(args, lines = [], program = exe) {
  const r = spawnSync(program, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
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

function newVault() {
  const root = newDrive();
  const v = randomBytes(32);
  const r = cli(["vault-create", root], [v.toString("hex")]);
  assert.equal(r.code, 0, r.err);
  return { root, v };
}

const list = (root, v) => cli(["vault-list", root], [v.toString("hex")]);
const entriesOf = (r) => {
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out).entries;
};

function add(root, v, origin, username, password) {
  const r = cli(["vault-add", root], [v.toString("hex"), origin, username, password]);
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

  const u = cli(
    ["vault-update", root],
    [v.toString("hex"), idA, "https://github.com", "alice2", "new-pw"],
  );
  assert.equal(u.code, 0, u.err);
  const d = cli(["vault-delete", root], [v.toString("hex"), idB]);
  assert.equal(d.code, 0, d.err);
  entries = entriesOf(list(root, v));
  assert.deepEqual(
    entries.map((e) => [e.id, e.username, e.password]),
    [[idA, "alice2", "new-pw"]],
  );

  assert.equal(cli(["vault-delete", root], [v.toString("hex"), idB]).code, 7, "unknown id");
  assert.equal(
    cli(["vault-update", root], [v.toString("hex"), idB, "https://a.example", "x", "y"]).code,
    7,
  );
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
  assert.equal(cli(["vault-create", root], [randomBytes(32).toString("hex")]).code, 7);
  assert.deepEqual(readFileSync(vaultPath(root)), before);
  assert.equal(entriesOf(list(root, v)).length, 0);

  const bare = join(out, "no-key");
  mkdirSync(bare, { recursive: true });
  assert.equal(cli(["vault-create", bare], [randomBytes(32).toString("hex")]).code, 6);
  assert.ok(!existsSync(vaultPath(bare)));
  assert.equal(cli(["vault-create", bare], ["not-hex"]).code, 7, "bad vault key input");
});

test("the real build has no vault-* test commands", () => {
  const root = newDrive();
  for (const cmd of ["vault-create", "vault-list", "vault-add", "vault-update", "vault-delete"]) {
    assert.equal(cli([cmd, root], [randomBytes(32).toString("hex")], realExe).code, 2, cmd);
  }
  assert.ok(!existsSync(vaultPath(root)));
});
