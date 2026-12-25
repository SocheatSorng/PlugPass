// One drive, several PCs (phase 12). Two throwaway registry keys stand in for two PCs and one folder
// for the drive they share. Passwords are fake; nobody is signed in.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { testRegKey, signInValues, deleteRegKey } from "./winlib.js";
import { buildList, listPath, oldPath, parseList, readList, writeList } from "./winkeys.js";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const harness = fileURLToPath(new URL("../bin/test/credprov-harness.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/windows-key-list", import.meta.url));
const home = join(out, "home");
const drive = join(out, "drive");
const pcA = { reg: testRegKey(), name: "DESKTOP-A", password: "fake-password-of-A" };
const pcB = { reg: testRegKey(), name: "LÄPTOP-B", password: "fake-pässword-of-B-2" };
const stranger = { reg: testRegKey(), name: "STRANGER", password: "" };

const envOf = (pc, extra) => ({
  ...process.env,
  PLUGPASS_HOME: home,
  PLUGPASS_TEST_REGKEY: pc.reg,
  PLUGPASS_TEST_PCNAME: pc.name,
  ...extra,
});
function run(pc, args, stdin = "") {
  const r = spawnSync(exe, args, { env: envOf(pc), input: stdin, timeout: 60000 });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}
const enrol = (pc, root = drive) => run(pc, ["enrol-windows", root], `${pc.password}\r\n`);
const idOn = (pc) => signInValues(pc.reg).filter((n) => n.length === 32);

// The whole sign-in screen conversation, as LogonUI has it.
function signIn(pc, root = drive) {
  const r = spawnSync(harness, ["test", "logon"], {
    env: envOf(pc, {
      PLUGPASS_KEY_DIR: root,
      PLUGPASS_HARNESS_EXPECT: pc.password,
      PLUGPASS_HARNESS_REPORT: "success",
    }),
    timeout: 30000,
  });
  assert.equal(r.status, 0, r.stderr.toString());
  return r.stdout.toString();
}

// The tile's drive reader over every folder in `folder`, in one process: { name: "ok" | "none" }.
function probeAll(pc, folder) {
  const r = spawnSync(harness, ["probe", folder], { env: envOf(pc), timeout: 60000 });
  assert.equal(r.status, 0, `the tile's reader crashed or failed: ${r.status} ${r.stderr}`);
  const lines = r.stdout.toString().trim().split(/\r?\n/);
  return Object.fromEntries(lines.map((l) => l.split(" ")));
}

before(() => {
  for (const f of [exe, harness]) assert.ok(existsSync(f), `build first: ${f}`);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(drive, { recursive: true });
  for (const pc of [pcA, pcB]) {
    const r = enrol(pc);
    assert.equal(r.code, 0, r.err);
  }
});
after(() => {
  rmSync(out, { recursive: true, force: true });
  for (const pc of [pcA, pcB, stranger]) deleteRegKey(pc.reg);
});

test("one drive signs in to both PCs, each with its own password, and to no other PC", () => {
  for (const pc of [pcA, pcB]) {
    const t = signIn(pc);
    assert.match(t, /^count 1 auto 1/m, pc.name);
    assert.match(t, /^password-match 1/m, pc.name);
  }
  assert.match(signIn(stranger), /^count 0 auto 0/m);
});

test("the file is exactly as the spec says: one entry per PC, names, no user name or password", () => {
  const bytes = readFileSync(listPath(drive));
  assert.equal(bytes.length, 16 + 80 * 2);
  assert.ok(bytes.subarray(10, 16).every((b) => b === 0));
  const [a, b] = parseList(bytes);
  assert.deepEqual([a.name, b.name], [pcA.name, pcB.name]);
  assert.deepEqual([a.id.toString("hex")], idOn(pcA));
  assert.deepEqual([b.id.toString("hex")], idOn(pcB));
  assert.notDeepEqual(a.k, b.k);
  for (const secret of [pcA.password, pcB.password, process.env.USERNAME]) {
    for (const enc of ["utf8", "utf16le"]) {
      assert.equal(bytes.includes(Buffer.from(secret, enc)), false, `${enc} secret on the drive`);
    }
  }
  assert.equal(existsSync(oldPath(drive)), false, "nothing writes the one-PC file any more");
});

test("turning on again on one PC leaves the other PC's entry byte-identical", () => {
  const before = readList(drive);
  assert.equal(enrol(pcA).code, 0);
  const now = readList(drive);
  assert.equal(now.length, 2);
  const b = now.find((e) => e.name === pcB.name);
  assert.deepEqual(b.raw, before.find((e) => e.name === pcB.name).raw);
  const a = now.find((e) => e.name === pcA.name);
  assert.notDeepEqual(a.k, before.find((e) => e.name === pcA.name).k, "a new key every time");
  assert.deepEqual(idOn(pcA), [a.id.toString("hex")], "PC A's old half is gone");
  assert.match(signIn(pcB), /^password-match 1/m);
});

test("a file built from the spec works in the helper and the tile, wherever this PC's entry is", () => {
  const mine = readList(drive).find((e) => e.name === pcA.name);
  const other = () => ({ id: randomBytes(16), k: randomBytes(32), name: "OTHER" });
  const wrongK = { ...mine, k: randomBytes(32), name: "WRONG-K" };
  const cases = join(out, "built");
  const lists = {
    first: [mine, other()],
    last: [...Array.from({ length: 7 }, other), mine],
    "after-a-wrong-key": [wrongK, mine], // a bad entry can't hide the good one after it
    "only-wrong-key": [wrongK, other()],
    empty: [],
  };
  for (const [name, list] of Object.entries(lists)) writeList(join(cases, name), buildList(list));
  assert.deepEqual(probeAll(pcA, cases), {
    first: "ok",
    last: "ok",
    "after-a-wrong-key": "ok",
    "only-wrong-key": "none",
    empty: "none",
  });
  for (const name of ["first", "last", "after-a-wrong-key"]) {
    assert.equal(run(pcA, ["windows-check", join(cases, name)]).code, 0, name);
  }
  assert.equal(run(pcA, ["windows-check", join(cases, "only-wrong-key")]).code, 6);
});

test("hostile files: never a sign-in, never a crash", () => {
  const good = readFileSync(listPath(drive));
  const cases = join(out, "hostile");
  const expected = { good: "ok" };
  writeList(join(cases, "good"), good);
  const add = (name, bytes) => {
    writeList(join(cases, name), bytes);
    expected[name] = "none";
  };
  const changed = (at, value) => {
    const b = Buffer.from(good);
    b[at] = value;
    return b;
  };
  const padded = Buffer.concat([good, Buffer.alloc(657 - good.length)]);
  for (let n = 0; n <= 657; n++) if (n !== good.length) add(`length-${n}`, padded.subarray(0, n));
  for (let n = 0; n <= 255; n++) if (n !== good[9]) add(`count-${n}`, changed(9, n));
  for (const v of [0, 2, 255]) add(`version-${v}`, changed(8, v));
  for (let i = 0; i < 8; i++) add(`magic-${i}`, changed(i, good[i] ^ 1));
  for (let i = 0; i < 100; i++) add(`random-${i}`, randomBytes(1 + i * 7));
  for (const count of [9, 255]) {
    const full = Buffer.concat([good, randomBytes(16 + 80 * count - good.length)]);
    full[9] = count;
    add(`too-many-${count}`, full);
  }
  add("huge", Buffer.concat([good, Buffer.alloc(1 << 20)]));
  assert.deepEqual(probeAll(pcA, cases), expected);
});

test("a damaged or newer list is never overwritten by turning on", () => {
  const good = readFileSync(listPath(drive));
  const newer = Buffer.from(good);
  newer[8] = 2;
  const halves = idOn(pcA);
  for (const [name, bytes] of [
    ["damaged", good.subarray(0, 100)],
    ["newer", newer],
  ]) {
    const root = join(out, name);
    writeList(root, bytes);
    const r = enrol(pcA, root);
    assert.equal(r.code, 6, r.err);
    assert.ok(r.err.includes(name), r.err);
    assert.deepEqual(readFileSync(listPath(root)), Buffer.from(bytes));
    assert.deepEqual(idOn(pcA), halves, "nothing left behind in the registry");
  }
});

test("a ninth PC is refused; a PC already in a full list can turn on again", () => {
  const root = join(out, "full");
  cpSync(drive, root, { recursive: true });
  const others = Array.from({ length: 6 }, (_, i) => ({
    id: randomBytes(16),
    k: randomBytes(32),
    name: `PC-${i}`,
  }));
  writeList(root, buildList([...readList(drive), ...others]));
  const r = enrol({ ...stranger, password: "fake" }, root);
  assert.equal(r.code, 7, r.err);
  assert.equal(idOn(stranger).length, 0);
  assert.equal(readList(root).length, 8);
  assert.equal(enrol(pcB, root).code, 0);
  assert.equal(readList(root).length, 8);
});
