// Backups of the saved logins (phase 9): PlugPass-backup-<date>.ppbackup, format v1, under a
// recovery code. Node implements the format and the code from docs/phase9-plan.md on its own and
// checks the helper both ways: it decrypts what the helper wrote and writes files the helper must
// read or refuse. A folder under tests/out stands in for the drive and PLUGPASS_HOME for this PC;
// PINs, passphrases, codes and logins are fake.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createCipheriv, createDecipheriv, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-backup", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";
const PASS = "vault pässphrase for tests";

// Format v1 (docs/phase9-plan.md).
const HEADER = 46;
const MAC = 32;
const ITER = 600000;
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function cli(args, lines = [], program = exe, env = {}) {
  const r = spawnSync(program, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home, ...env },
    timeout: 120000,
    maxBuffer: 64 * 1024 * 1024, // big vaults list megabytes of logins
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

// Node's own recovery code: 24 data characters, check = sum((2i+1) * value) mod 32.
const checkChar = (data) =>
  ALPHABET[[...data].reduce((s, c, i) => s + (2 * i + 1) * ALPHABET.indexOf(c), 0) % 32];
function nodeCode() {
  let data = "";
  for (const b of randomBytes(24)) data += ALPHABET[b & 31];
  return data + checkChar(data);
}
const normalize = (typed) =>
  typed.replace(/[\s-]/g, "").toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
const groups = (code) => code.match(/.{5}/g).join("-");

const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
const keys = (code, salt, iter) => {
  const dk = pbkdf2Sync(Buffer.from(normalize(code), "ascii"), salt, iter, 64, "sha256");
  return { enc: dk.subarray(0, 32), mac: dk.subarray(32) };
};

// Node writing a backup file: fields as given, so tests can make bad ones with a valid MAC.
function nodeEncode(doc, code, { iter = ITER, version = 1 } = {}) {
  const salt = randomBytes(16);
  const iv = randomBytes(16);
  const { enc, mac } = keys(code, salt, iter);
  const c = createCipheriv("aes-256-cbc", enc, iv);
  const plain = Buffer.from(typeof doc === "string" ? doc : JSON.stringify(doc), "utf8");
  const ct = Buffer.concat([c.update(plain), c.final()]);
  const h = Buffer.alloc(HEADER);
  h.write("PPBK", 0, "ascii");
  h.writeUInt16LE(version, 4);
  h.writeInt32LE(iter, 6);
  salt.copy(h, 10);
  iv.copy(h, 26);
  h.writeInt32LE(ct.length, 42);
  const body = Buffer.concat([h, ct]);
  return Buffer.concat([body, hmac(mac, body)]);
}

// Node reading a backup: header, MAC (before decrypting), then the JSON.
function nodeDecode(buf, code) {
  assert.equal(buf.subarray(0, 4).toString("ascii"), "PPBK");
  assert.equal(buf.readUInt16LE(4), 1);
  const iter = buf.readInt32LE(6);
  assert.ok(iter >= ITER);
  const len = buf.readInt32LE(42);
  assert.equal(len, buf.length - HEADER - MAC);
  const { enc, mac } = keys(code, buf.subarray(10, 26), iter);
  assert.deepEqual(
    hmac(mac, buf.subarray(0, buf.length - MAC)),
    buf.subarray(buf.length - MAC),
    "MAC",
  );
  const d = createDecipheriv("aes-256-cbc", enc, buf.subarray(26, 42));
  return JSON.parse(
    Buffer.concat([d.update(buf.subarray(HEADER, HEADER + len)), d.final()]).toString("utf8"),
  );
}

const doc = (entries) => ({
  format: "plugpass-backup",
  version: 1,
  created: "2026-11-29T10:00:00Z",
  entries,
});
const login = (i, extra = {}) => ({
  origin: `https://site${i}.example`,
  username: `user${i}`,
  password: `backup-pw-${i}`,
  created: "2026-11-28T00:00:00Z",
  updated: "2026-11-28T00:00:00Z",
  ...extra,
});

let count = 0;
function newVault(logins = []) {
  const root = join(out, `drive${++count}`);
  mkdirSync(root, { recursive: true });
  let r = cli(["create-key", root], [PIN, PIN]);
  assert.equal(r.code, 0, r.err);
  r = cli(["vault-create", root], [PIN, PASS]);
  assert.equal(r.code, 0, r.err);
  for (const [origin, username, password] of logins) {
    r = cli(["vault-add", root], [`pin:${PIN}`, origin, username, password]);
    assert.equal(r.code, 0, r.err);
  }
  return root;
}
function newFolder() {
  const dir = join(out, `folder${++count}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function backup(root, folder, env = {}) {
  const r = cli(["vault-backup", root, folder], [`pin:${PIN}`], exe, env);
  const code = /^code (\S+)/m.exec(r.out)?.[1];
  const file = /^file (.+?)\r?$/m.exec(r.out)?.[1];
  return { ...r, recovery: code, file };
}

const read = (file, code) => cli(["backup-read", file], [code]);
const entriesOf = (r) => {
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out).entries;
};

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("Node's crypto reads a backup the helper wrote", () => {
  const root = newVault([
    ["https://github.com", "alice", "gh-pässword-1"],
    ["https://example.com:8443", "bob", 'ex, "quoted" pw'],
  ]);
  const folder = newFolder();
  const b = backup(root, folder);
  assert.equal(b.code, 0, b.err);
  assert.match(b.recovery.replace(/-/g, ""), /^[0-9A-HJKMNP-TV-Z]{25}$/);
  assert.equal(groups(b.recovery.replace(/-/g, "")), b.recovery, "five groups of five");
  assert.match(b.file, /PlugPass-backup-\d{4}-\d{2}-\d{2}\.ppbackup$/);
  assert.deepEqual(readdirSync(folder), [b.file.split("\\").pop()], "only the backup is left");
  const plain = nodeDecode(readFileSync(b.file), b.recovery);
  assert.equal(plain.format, "plugpass-backup");
  assert.equal(plain.version, 1);
  assert.match(plain.created, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  const got = plain.entries
    .map(({ origin, username, password }) => [origin, username, password])
    .sort();
  assert.deepEqual(got, [
    ["https://example.com:8443", "bob", 'ex, "quoted" pw'],
    ["https://github.com", "alice", "gh-pässword-1"],
  ]);
  for (const e of plain.entries) {
    assert.deepEqual(
      Object.keys(e).sort(),
      ["created", "origin", "password", "updated", "username"],
      "no ids",
    );
  }
});

test("the helper reads a backup Node wrote", () => {
  const code = nodeCode();
  const file = join(newFolder(), "node.ppbackup");
  writeFileSync(file, nodeEncode(doc([login(1), login(2, { password: "ünïcode pw" })]), code));
  const got = entriesOf(read(file, groups(code)));
  assert.deepEqual(
    got.map((e) => [e.origin, e.username, e.password, e.updated]),
    [
      ["https://site1.example", "user1", "backup-pw-1", "2026-11-28T00:00:00Z"],
      ["https://site2.example", "user2", "ünïcode pw", "2026-11-28T00:00:00Z"],
    ],
  );
});

test("the right code opens it in any spelling; a typo is caught; a wrong code is wrong", () => {
  let code = nodeCode();
  while (!/[01]/.test(code)) code = nodeCode(); // so the O/I/L spellings have something to change
  const file = join(newFolder(), "spell.ppbackup");
  writeFileSync(file, nodeEncode(doc([login(1)]), code));
  const spellings = [
    code,
    groups(code),
    groups(code).toLowerCase(),
    code.match(/.{5}/g).join(" "),
    ` ${code.slice(0, 3)} ${code.slice(3)} `,
    code.replace(/0/g, "O").replace(/1/g, "I"),
    code.replace(/0/g, "o").replace(/1/g, "l"),
  ];
  for (const s of spellings) {
    const r = read(file, s);
    assert.equal(r.code, 0, `${s}: ${r.err}`);
  }
  // Every single wrong character is caught by the check character, before any decrypting.
  const lines = [];
  for (let i = 0; i < 25; i++) {
    const c = code[i];
    lines.push(
      code.slice(0, i) + ALPHABET[(ALPHABET.indexOf(c) + 1 + (i % 31)) % 32] + code.slice(i + 1),
    );
  }
  const checked = cli(["recovery-code-check"], lines).out.trim().split(/\r?\n/);
  assert.equal(checked.length, 25);
  for (const line of checked) assert.match(line, /has a typo/);
  const typo = read(file, lines[7]);
  assert.equal(typo.code, 7, typo.err);
  assert.match(typo.err, /has a typo/);
  // Wrong length, letters outside the alphabet.
  assert.match(read(file, code.slice(0, 24)).err, /25 letters and digits/);
  assert.match(read(file, `${code.slice(0, 24)}U`).err, /has a typo/);
  // Another valid code: "wrong code".
  const wrong = read(file, nodeCode());
  assert.equal(wrong.code, 3, wrong.err);
  assert.match(wrong.err, /doesn't open this backup/);
  // Node agrees with the helper's normalising.
  const norm = cli(
    ["recovery-code-check"],
    [groups(code).toLowerCase().replace(/0/g, "o")],
  ).out.trim();
  assert.equal(norm, code);
});

test("damaged, cut-off, weak, newer and oversized files are refused, and never changed", () => {
  const code = nodeCode();
  const good = nodeEncode(doc([login(1)]), code);
  const folder = newFolder();
  const cases = {};
  // A flipped bit in every region: magic, version, iterations, salt, IV, length, ciphertext, MAC.
  for (const at of [0, 4, 7, 12, 30, 43, HEADER + 3, good.length - 40, good.length - 1]) {
    const b = Buffer.from(good);
    b[at] ^= 0x10;
    cases[`flip-${at}`] = b;
  }
  cases.cut = good.subarray(0, good.length - 1);
  cases["cut-block"] = good.subarray(0, good.length - 16);
  cases.header = good.subarray(0, HEADER);
  cases.empty = Buffer.alloc(0);
  cases.weak = nodeEncode(doc([login(1)]), code, { iter: ITER - 1 });
  cases.newer = nodeEncode(doc([login(1)]), code, { version: 2 });
  cases["newer-inside"] = nodeEncode({ ...doc([login(1)]), version: 2 }, code);
  cases["other-format"] = nodeEncode({ ...doc([login(1)]), format: "something-else" }, code);
  cases["not-json"] = nodeEncode("{not json", code);
  cases["too-many"] = nodeEncode(doc(Array.from({ length: 5001 }, (_, i) => login(i))), code);
  cases.huge = Buffer.concat([good.subarray(0, HEADER), Buffer.alloc(9 * 1024 * 1024)]);
  const messages = {
    "flip-0": /isn't a PlugPass backup/,
    "flip-4": /newer PlugPass/,
    newer: /newer PlugPass/,
    "newer-inside": /newer PlugPass/,
    empty: /isn't a PlugPass backup/,
  };
  for (const [name, bytes] of Object.entries(cases)) {
    const file = join(folder, `${name}.ppbackup`);
    writeFileSync(file, bytes);
    const before = statSync(file).mtimeMs;
    const r = read(file, code);
    assert.notEqual(r.code, 0, name);
    assert.equal(r.out, "", `${name}: printed something`);
    assert.match(r.err, messages[name] ?? /damaged|doesn't open this backup/, `${name}: ${r.err}`);
    assert.deepEqual(readFileSync(file), bytes, `${name}: file changed`);
    assert.equal(statSync(file).mtimeMs, before, `${name}: file touched`);
  }
});

test("recovery codes have 120 random bits: a thousand are all different and use the whole alphabet", () => {
  const r = cli(["recovery-codes", "1000"]);
  assert.equal(r.code, 0, r.err);
  const codes = r.out
    .trim()
    .split(/\r?\n/)
    .map((c) => c.replace(/-/g, ""));
  assert.equal(codes.length, 1000);
  assert.equal(new Set(codes).size, 1000);
  const seen = Array.from({ length: 24 }, () => new Set());
  const counts = new Map();
  for (const c of codes) {
    assert.match(c, /^[0-9A-HJKMNP-TV-Z]{25}$/);
    assert.equal(c[24], checkChar(c.slice(0, 24)), `check character of ${c}`);
    for (let i = 0; i < 24; i++) {
      seen[i].add(c[i]);
      counts.set(c[i], (counts.get(c[i]) ?? 0) + 1);
    }
  }
  for (let i = 0; i < 24; i++)
    assert.equal(seen[i].size, 32, `position ${i} uses all 32 characters`);
  // 24000 characters: each of the 32 should appear about 750 times.
  for (const [c, n] of counts) assert.ok(n > 600 && n < 900, `${c} appears ${n} times`);
});

// Every file under dir, for checking that a secret isn't in any of them.
function allFiles(dir) {
  const files = [];
  for (const name of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, name.name);
    if (name.isDirectory()) files.push(...allFiles(p));
    else files.push(p);
  }
  return files;
}

test("the code and the passwords never reach stderr, logs or other files", () => {
  const secret = "backup-secret-pw-77";
  const root = newVault([["https://secret.example", "carol", secret]]);
  const folder = newFolder();
  const b = backup(root, folder);
  assert.equal(b.code, 0, b.err);
  const code = b.recovery.replace(/-/g, "");
  assert.ok(!b.err.includes(code) && !b.err.includes(b.recovery) && !b.err.includes(secret));
  assert.ok(!b.out.includes(secret));
  const r = read(b.file, b.recovery);
  assert.ok(!r.err.includes(code));
  for (const file of [...allFiles(home), ...allFiles(root), ...allFiles(folder)]) {
    const bytes = readFileSync(file);
    for (const s of [code, b.recovery, secret]) {
      for (const enc of ["utf8", "utf16le"]) {
        assert.ok(!bytes.includes(Buffer.from(s, enc)), `${s} found in ${file}`);
      }
    }
  }
});

test("a backup that doesn't read back is not kept; an existing file is never overwritten", () => {
  const root = newVault([["https://a.example", "a", "pw-a"]]);
  const folder = newFolder();
  const bad = backup(root, folder, { PLUGPASS_TEST_CORRUPT_BACKUP: "1" });
  assert.equal(bad.code, 6, bad.err);
  assert.match(bad.err, /didn't read back correctly/);
  assert.deepEqual(readdirSync(folder), [], "nothing left behind");

  const first = backup(root, folder);
  assert.equal(first.code, 0, first.err);
  const firstBytes = readFileSync(first.file);
  const second = backup(root, folder);
  const third = backup(root, folder);
  assert.equal(second.code, 0, second.err);
  assert.match(second.file, /-2\.ppbackup$/);
  assert.match(third.file, /-3\.ppbackup$/);
  assert.deepEqual(readFileSync(first.file), firstBytes, "first backup unchanged");
  assert.notEqual(first.recovery, second.recovery, "a new code for each backup");
  // Each code opens its own file only.
  assert.equal(read(second.file, second.recovery).code, 0);
  assert.equal(read(second.file, first.recovery).code, 3);
  assert.equal(readdirSync(folder).length, 3);
});

test("a backup to a folder that doesn't exist fails cleanly", () => {
  const root = newVault([["https://a.example", "a", "pw-a"]]);
  const r = backup(root, join(out, "no-such-folder"));
  assert.equal(r.code, 6);
  assert.match(r.err, /doesn't exist/);
});

test("the real build has none of the backup test commands", () => {
  const root = newVault();
  const folder = newFolder();
  for (const args of [
    ["vault-backup", root, folder],
    ["vault-restore", root, join(folder, "x.ppbackup")],
    ["vault-import-csv", root, join(folder, "x.csv")],
    ["backup-read", join(folder, "x.ppbackup")],
    ["recovery-codes", "3"],
    ["recovery-code-check"],
  ]) {
    const r = cli(args, [`pin:${PIN}`], realExe);
    assert.equal(r.code, 2, args[0]);
    assert.equal(r.out, "", args[0]);
  }
  assert.deepEqual(readdirSync(folder), []);
});

// Task 2: restore = merge into the drive's logins (newest "updated" wins, nothing deleted).

const vaultPath = (root) => join(root, "PlugPass", "plugpass.ppvault");
function newDrive(env = {}) {
  const root = join(out, `drive${++count}`);
  mkdirSync(root, { recursive: true });
  const r = cli(["create-key", root], [PIN, PIN], exe, env);
  assert.equal(r.code, 0, r.err);
  return root;
}
const list = (root) => entriesOf(cli(["vault-list", root], [`pin:${PIN}`]));
const triples = (entries) => entries.map((e) => [e.origin, e.username, e.password]).sort();
const restore = (root, file, code, env = {}) =>
  cli(["vault-restore", root, file], [`pin:${PIN}`, code], exe, env);
const restoreNew = (root, file, code) =>
  cli(["vault-restore", root, file], [`new:${PIN}`, PASS, code]);
function nodeBackup(entries) {
  const code = nodeCode();
  const file = join(newFolder(), "node.ppbackup");
  writeFileSync(file, nodeEncode(doc(entries), code));
  return { file, code: groups(code) };
}

test("back up a drive and restore it onto a fresh drive: the same logins", () => {
  const logins = [
    ["https://github.com", "alice", "gh-pw-1"],
    ["https://example.com:8443", "bob", "ex-pw-2"],
    ["https://mail.example", "carol", "mail-pw-3"],
  ];
  const a = newVault(logins);
  const b = backup(a, newFolder());
  assert.equal(b.code, 0, b.err);
  const fresh = newDrive();
  const r = restoreNew(fresh, b.file, b.recovery.toLowerCase());
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Created vault/);
  assert.match(r.out, /Added 3, updated 0, already up to date 0, skipped 0\./);
  const got = list(fresh);
  assert.deepEqual(triples(got), triples(list(a)));
  // Timestamps come along; ids are new.
  const byUser = Object.fromEntries(list(a).map((e) => [e.username, e]));
  for (const e of got) {
    assert.equal(e.updated, byUser[e.username].updated);
    assert.notEqual(e.id, byUser[e.username].id);
  }
  // The new vault opens with the new passphrase as well as the PIN.
  const p = cli(["vault-list", fresh], [`passphrase:${PASS}`]);
  assert.equal(p.code, 0, p.err);
});

test("a wrong code or a bad file on a new drive creates nothing", () => {
  const { file, code } = nodeBackup([login(1)]);
  const fresh = newDrive();
  assert.equal(restoreNew(fresh, file, groups(nodeCode())).code, 3);
  assert.equal(restoreNew(fresh, file, code.slice(0, 20)).code, 7);
  assert.ok(!existsSync(vaultPath(fresh)), "no vault made");
  assert.equal(restoreNew(fresh, file, code).code, 0);
  assert.ok(existsSync(vaultPath(fresh)));
});

test("the restore summary can't be spoofed by names in a crafted backup", () => {
  // A username with a line break or a right-to-left override could fake a line of the summary.
  const fresh = newDrive();
  const b = nodeBackup([
    login(1, { username: "a\u202Eb" }),
    login(2, { username: "x\n\nNothing on the drive was changed." }),
  ]);
  const r = restoreNew(fresh, b.file, b.code);
  assert.equal(r.code, 0, r.err);
  const lines = r.out.split(/\r?\n/);
  for (const line of lines.filter((l) => l.startsWith("added: "))) {
    assert.doesNotMatch(line, /[\u202A-\u202E\u2066-\u2069]/, line);
  }
  assert.ok(!lines.includes("Nothing on the drive was changed."), r.out);
});

test("restore merges: newer wins, older is kept, nothing is deleted, the counts are right", () => {
  const old = "2020-01-01T00:00:00Z";
  const fresh = newDrive();
  const first = nodeBackup([
    login(1, { updated: old }),
    login(2, { updated: old }),
    login(3, { updated: old }),
    login(9, { updated: old }), // not in the second backup: never deleted
  ]);
  assert.equal(restoreNew(fresh, first.file, first.code).code, 0);
  const second = nodeBackup([
    login(1, { updated: "2021-01-01T00:00:00Z" }), // same password: up to date
    login(2, { password: "older-pw", updated: "2019-01-01T00:00:00Z" }), // older: drive kept
    login(3, { password: "newer-pw", updated: "2025-01-01T00:00:00Z" }), // newer: updated
    login(4), // new: added
    login(5, { origin: "http://plain.example" }), // not https: skipped
    login(6, { password: "" }), // empty: skipped
    { origin: "https://shape.example", username: 7, password: "x" }, // wrong shape: skipped
  ]);
  const r = restore(fresh, second.file, second.code);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Added 1, updated 1, already up to date 2, skipped 3\./);
  assert.match(r.out, /^updated: site3\.example \(user3\)\r?$/m);
  // Added logins are listed too (phase 10, decision 5), and only those.
  assert.deepEqual(
    r.out.split(/\r?\n/).filter((l) => l.startsWith("added: ")),
    ["added: site4.example (user4)"],
  );
  const got = Object.fromEntries(list(fresh).map((e) => [e.username, e]));
  assert.deepEqual(Object.keys(got).sort(), ["user1", "user2", "user3", "user4", "user9"]);
  assert.equal(got.user2.password, "backup-pw-2");
  assert.equal(got.user2.updated, old);
  assert.equal(got.user3.password, "newer-pw");
  assert.equal(got.user3.updated, "2025-01-01T00:00:00Z");
  assert.equal(got.user9.password, "backup-pw-9");
  // The drive's .bak keeps the file from before the restore.
  assert.ok(existsSync(`${vaultPath(fresh)}.bak`));
  assert.ok(!r.out.includes("newer-pw") && !r.err.includes("newer-pw"));
});

test("a backup with newer passwords updates the drive; restoring an old one changes nothing", () => {
  const a = newVault([["https://github.com", "alice", "pw-old"]]);
  const oldBackup = backup(a, newFolder());
  assert.equal(oldBackup.code, 0, oldBackup.err);
  const fresh = newDrive();
  assert.equal(restoreNew(fresh, oldBackup.file, oldBackup.recovery).code, 0);
  // Change the password on drive A (a later "updated"), back up again, restore onto the copy.
  const id = list(a)[0].id;
  const u = cli(["vault-update", a], [`pin:${PIN}`, id, "https://github.com", "alice", "pw-new"]);
  assert.equal(u.code, 0, u.err);
  const newBackup = backup(a, newFolder());
  const r = restore(fresh, newBackup.file, newBackup.recovery);
  assert.match(r.out, /Added 0, updated 1, already up to date 0, skipped 0\./);
  assert.equal(list(fresh)[0].password, "pw-new");
  // The old backup onto drive A: A's newer password stays.
  const back = restore(a, oldBackup.file, oldBackup.recovery);
  assert.match(back.out, /Added 0, updated 0, already up to date 1, skipped 0\./);
  assert.equal(list(a)[0].password, "pw-new");
});

test("restoring twice changes nothing the second time (the vault file is byte-for-byte the same)", () => {
  const { file, code } = nodeBackup([login(1), login(2)]);
  const root = newVault([["https://other.example", "x", "pw-x"]]);
  assert.match(restore(root, file, code).out, /Added 2,/);
  const before = readFileSync(vaultPath(root));
  const again = restore(root, file, code);
  assert.equal(again.code, 0, again.err);
  assert.match(again.out, /Added 0, updated 0, already up to date 2, skipped 0\./);
  assert.deepEqual(readFileSync(vaultPath(root)), before);
});

test("a backup made on another PC restores here", () => {
  const otherHome = join(out, "other-pc-home");
  mkdirSync(otherHome, { recursive: true });
  const env = { PLUGPASS_HOME: otherHome };
  const there = newDrive(env);
  assert.equal(cli(["vault-create", there], [PIN, PASS], exe, env).code, 0);
  const add = cli(
    ["vault-add", there],
    [`pin:${PIN}`, "https://far.example", "dave", "far-pw"],
    exe,
    env,
  );
  assert.equal(add.code, 0, add.err);
  const b = cli(["vault-backup", there, newFolder()], [`pin:${PIN}`], exe, env);
  assert.equal(b.code, 0, b.err);
  const code = /^code (\S+)/m.exec(b.out)[1];
  const file = /^file (.+?)\r?$/m.exec(b.out)[1];
  const here = newVault();
  const r = restore(here, file, code);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(triples(list(here)), [["https://far.example", "dave", "far-pw"]]);
});

test("a restore cut off by a pulled drive leaves the old logins", () => {
  const { file, code } = nodeBackup([login(1), login(2)]);
  for (const point of ["temp-partial", "temp-written", "backup-made"]) {
    const root = newVault([["https://keep.example", "keep", "keep-pw"]]);
    const cut = restore(root, file, code, { PLUGPASS_TEST_CUT_WRITE: point });
    assert.equal(cut.code, 99, `${point}: ${cut.err}`);
    assert.deepEqual(triples(list(root)), [["https://keep.example", "keep", "keep-pw"]], point);
    // Restoring again afterwards works.
    assert.match(restore(root, file, code).out, /Added 2,/, point);
  }
});

test("a backup dated in the future (a PC clock ahead) never replaces a newer password", () => {
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const hourAgo = iso(Date.now() - 3600 * 1000);
  const nextYear = iso(Date.now() + 365 * 24 * 3600 * 1000);
  const fresh = newDrive();
  const first = nodeBackup([login(1, { password: "drive-newer-pw", updated: hourAgo })]);
  assert.equal(restoreNew(fresh, first.file, first.code).code, 0);
  const future = nodeBackup([
    login(1, { password: "future-dated-old-pw", updated: nextYear }),
    login(2, { created: nextYear, updated: nextYear }), // added, but not dated in the future
  ]);
  const r = restore(fresh, future.file, future.code);
  assert.match(r.out, /Added 1, updated 0, already up to date 1, skipped 0\./);
  const got = Object.fromEntries(list(fresh).map((e) => [e.username, e]));
  assert.equal(got.user1.password, "drive-newer-pw");
  assert.equal(got.user1.updated, hourAgo);
  assert.ok(Date.parse(got.user2.updated) <= Date.now() + 1000, got.user2.updated);
  assert.ok(Date.parse(got.user2.created) <= Date.now() + 1000, got.user2.created);
});

test("a vault larger than 4 MB is backed up and restored whole", () => {
  const big = Array.from({ length: 2600 }, (_, i) =>
    login(i, { username: `user${i}-${"u".repeat(500)}`, password: `pw${i}-${"p".repeat(1000)}` }),
  );
  const { file, code } = nodeBackup(big);
  const root = newVault();
  assert.match(restore(root, file, code).out, /Added 2600,/);
  const b = backup(root, newFolder());
  assert.equal(b.code, 0, b.err);
  assert.ok(statSync(b.file).size > 4 * 1024 * 1024, "over the old 4 MB limit");
  assert.equal(entriesOf(read(b.file, b.recovery)).length, 2600);
});

test("a restore never takes the vault past 5000 logins", () => {
  const { file, code } = nodeBackup(Array.from({ length: 5000 }, (_, i) => login(i)));
  const root = newVault([["https://first.example", "first", "first-pw"]]);
  const r = restore(root, file, code);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Added 4999, updated 0, already up to date 0, skipped 0\./);
  assert.match(r.out, /full \(5000\), so 1 more weren't added/);
  assert.equal(list(root).length, 5000);
});

test("a wrong code or a damaged file restores nothing and leaves the drive as it was", () => {
  const { file, code } = nodeBackup([login(1)]);
  const root = newVault([["https://keep.example", "keep", "keep-pw"]]);
  const before = readFileSync(vaultPath(root));
  assert.equal(restore(root, file, groups(nodeCode())).code, 3);
  const damaged = Buffer.from(readFileSync(file));
  damaged[damaged.length - 5] ^= 1;
  const bad = join(newFolder(), "bad.ppbackup");
  writeFileSync(bad, damaged);
  assert.equal(restore(root, bad, code).code, 3);
  assert.deepEqual(readFileSync(vaultPath(root)), before);
});

// Task 4: the windows run the code the tests above drive, with no second copy of the logic.
test("the windows call Backup, Vault.Merge and CsvImport, and copy the code only through ClipboardGuard", () => {
  const src = (name) =>
    readFileSync(fileURLToPath(new URL(`../host/src/${name}`, import.meta.url)), "utf8");
  const saved = src("SavedLoginsForm.cs");
  for (const call of [
    "Backup.Write(",
    "_vault.Merge(contents.Entries, true)",
    "CsvImport.Read(path, result)",
    "CsvImport.Merge(_vault, logins, result)",
  ]) {
    assert.ok(saved.includes(call), `SavedLoginsForm calls ${call}`);
  }
  assert.ok(src("CreateVaultForm.cs").includes("VaultSetup.CreateFromBackup("));
  const forms = src("BackupForms.cs");
  assert.ok(forms.includes("Backup.Read(path, _code.Text"));
  for (const text of [saved, forms]) {
    assert.ok(
      !/Pbkdf2|HMACSHA256|Aes\b|ParseCsv|Rows\(/.test(text),
      "no crypto or parsing in the windows",
    );
  }
  // Decision 3 (changed 2026-11-29): Copy for the recovery code goes through ClipboardGuard only
  // (cleared after 60 s, kept out of clipboard history and cloud sync); the box can't be copied from.
  const codeForm = forms.slice(
    forms.indexOf("class RecoveryCodeForm"),
    forms.indexOf("class RestoreForm"),
  );
  assert.ok(codeForm.includes("ClipboardGuard.Copy(formatted)"));
  assert.ok(!/Clipboard\.|SetText|SetDataObject/.test(codeForm), "no direct clipboard use");
  assert.ok(codeForm.includes("ShortcutsEnabled = false"));
});
