// Turning off, removing a PC and replacing a damaged list (phase 12): each change touches only the PC it
// is about. Throwaway registry keys stand in for PCs, folders for drives. Passwords are fake.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { testRegKey, signInValues, deleteRegKey } from "./winlib.js";
import { buildList, buildOld, listPath, oldPath, readList, writeList } from "./winkeys.js";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const harness = fileURLToPath(new URL("../bin/test/credprov-harness.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/windows-key-remove", import.meta.url));
const home = join(out, "home");
const drives = join(out, "drives");
const drive = join(drives, "usb");
const pcA = { reg: testRegKey(), name: "PC-A" };
const pcB = { reg: testRegKey(), name: "PC-B" };
const more = ["PC-C", "PC-D", "PC-E"].map((name) => ({ reg: testRegKey(), name }));
const pcs = [pcA, pcB, ...more];

const envOf = (pc) => ({
  ...process.env,
  PLUGPASS_HOME: home,
  PLUGPASS_TEST_REGKEY: pc.reg,
  PLUGPASS_TEST_PCNAME: pc.name,
});
function run(pc, ...args) {
  const r = spawnSync(exe, args, { env: envOf(pc), input: "fake-password\r\n", timeout: 60000 });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}
function ok(pc, ...args) {
  const r = run(pc, ...args);
  assert.equal(r.code, 0, r.err);
  return r.out;
}
// What the Windows sign-in window shows for this drive on this PC.
const shown = (pc, root = drive) => JSON.parse(ok(pc, "windows-list", root));
const halves = (pc) => signInValues(pc.reg);
const entryOf = (pc) => readList(drive).find((e) => e.name === pc.name);

function signsIn(pc) {
  const r = spawnSync(harness, ["probe", drives], { env: envOf(pc), timeout: 60000 });
  assert.equal(r.status, 0, r.stderr.toString());
  return r.stdout.toString().trim() === "usb ok";
}
// Windows rejecting the saved password, as after a password change (the harness reports a failure).
function reject(pc) {
  const env = { ...envOf(pc), PLUGPASS_KEY_DIR: drive };
  const r = spawnSync(harness, ["test", "logon"], { env, timeout: 30000 });
  assert.match(r.stdout.toString(), /^after-report count 0/m);
}

beforeEach(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  for (const pc of pcs) deleteRegKey(pc.reg);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(drive, { recursive: true });
  ok(pcA, "enrol-windows", drive);
  ok(pcB, "enrol-windows", drive);
});
after(() => {
  rmSync(out, { recursive: true, force: true });
  for (const pc of pcs) deleteRegKey(pc.reg);
});

test("the window's list: this PC first and marked, the others by name", () => {
  const b = shown(pcB);
  assert.equal(b.state, "ok");
  assert.equal(b.on, true);
  assert.deepEqual(
    b.pcs.map((p) => [p.name, p.thisPc]),
    [
      ["PC-B", true],
      ["PC-A", false],
    ],
  );
});

test("turn off, a rejected password and 'all drives' on one PC leave the other PC's key alone", () => {
  const b = entryOf(pcB).raw;
  const same = (what) => {
    assert.deepEqual(entryOf(pcB).raw, b, what);
    assert.ok(signsIn(pcB), what);
  };
  reject(pcA);
  assert.equal(shown(pcA).rejected, true);
  assert.equal(shown(pcB).rejected, false);
  same("rejected on A");
  ok(pcA, "remove-windows", drive);
  assert.equal(signsIn(pcA), false);
  assert.deepEqual(halves(pcA), [], "the rejected mark goes too");
  same("turned off on A");
  ok(pcA, "enrol-windows", drive);
  ok(pcA, "remove-windows", "--all", drive);
  assert.deepEqual(halves(pcA), []);
  assert.equal(entryOf(pcA), undefined, "and this PC's key on the drive in hand");
  same("all drives off on A");
});

test("turn off from the command line without the drive is an error, not a false 'removed'", () => {
  assert.equal(run(pcA, "remove-windows", join(out, "nothing-here")).code, 6);
  assert.equal(halves(pcA).length, 1);
});

test("'all drives' still works when this drive's list can't be changed", () => {
  mkdirSync(join(`${listPath(drive)}.tmp`, "in-the-way"), { recursive: true });
  ok(pcA, "remove-windows", "--all", drive);
  assert.deepEqual(halves(pcA), []);
  assert.equal(signsIn(pcA), false);
});

test("a drive with only another PC's key is OFF here, and turning off deletes nothing", () => {
  ok(pcA, "remove-windows", drive);
  const elsewhere = join(out, "other-usb"); // another drive turned sign-in on for PC A
  mkdirSync(elsewhere, { recursive: true });
  ok(pcA, "enrol-windows", elsewhere);
  const list = readFileSync(listPath(drive));
  assert.equal(shown(pcA).on, false);
  ok(pcA, "remove-windows", drive);
  assert.deepEqual(readFileSync(listPath(drive)), list);
  // The same with a drive from 1.1.1, where this was a real bug.
  writeFileSync(oldPath(drive), buildOld(entryOf(pcB)));
  rmSync(listPath(drive));
  const old = readFileSync(oldPath(drive));
  assert.equal(shown(pcA).on, false);
  ok(pcA, "remove-windows", drive);
  assert.deepEqual(readFileSync(oldPath(drive)), old);
  assert.ok(signsIn(pcB));
});

test("remove another PC: only its key goes, and nothing in this PC's registry changes", () => {
  const before = halves(pcA);
  const a = entryOf(pcA).raw;
  const other = shown(pcA).pcs.find((p) => !p.thisPc);
  ok(pcA, "remove-pc", drive, other.id);
  assert.deepEqual(entryOf(pcA).raw, a);
  assert.equal(readList(drive).length, 1);
  assert.deepEqual(halves(pcA), before);
  assert.ok(signsIn(pcA));
  assert.equal(signsIn(pcB), false);
  assert.equal(shown(pcB).on, false, "PC B sees that it is off");
});

test("remove another PC refuses this PC's own key and unknown IDs", () => {
  const list = readFileSync(listPath(drive));
  const own = shown(pcA).pcs.find((p) => p.thisPc);
  assert.equal(run(pcA, "remove-pc", drive, own.id).code, 7);
  assert.equal(run(pcA, "remove-pc", drive, "00".repeat(16)).code, 7);
  assert.deepEqual(readFileSync(listPath(drive)), list);
});

test("a PC on 1.1.1 is listed without a name and can be removed", () => {
  const b = entryOf(pcB);
  writeList(drive, buildList([entryOf(pcA)]));
  writeFileSync(oldPath(drive), buildOld(b));
  const [mine, old] = shown(pcA).pcs;
  assert.equal(mine.thisPc, true);
  assert.equal(old.name, "A PC set up with PlugPass 1.1.1 or older");
  ok(pcA, "remove-pc", drive, old.id);
  assert.equal(existsSync(oldPath(drive)), false);
  assert.ok(signsIn(pcA));
});

test("names from the drive are shown without control or text-direction characters", () => {
  const entry = (name) => ({ id: randomBytes(16), k: randomBytes(32), name });
  writeList(
    drive,
    buildList([entry("A\u202EB\u0000C\r\nD"), entry("\u200B\u0007"), entry(""), entry("LÄPTOP")]),
  );
  assert.deepEqual(
    shown(pcA).pcs.map((p) => p.name),
    ["ABCD", "Unnamed PC", "Unnamed PC", "LÄPTOP"],
  );
});

test("a damaged list is replaced only when confirmed; a newer one never", () => {
  const good = readFileSync(listPath(drive));
  writeList(drive, good.subarray(0, 100));
  assert.equal(shown(pcA).state, "damaged");
  assert.equal(shown(pcA).on, false);
  assert.equal(run(pcA, "enrol-windows", drive).code, 6);
  ok(pcA, "enrol-windows", drive, "--replace-damaged");
  assert.equal(readList(drive).length, 1);
  assert.ok(signsIn(pcA));
  const newer = Buffer.from(good);
  newer[8] = 2;
  writeList(drive, newer);
  assert.equal(shown(pcA).state, "newer");
  assert.equal(run(pcA, "enrol-windows", drive, "--replace-damaged").code, 6);
  for (const args of [
    ["remove-windows", drive],
    ["remove-windows", "--all", drive],
  ])
    ok(pcA, ...args);
  assert.deepEqual(readFileSync(listPath(drive)), newer);
});

test("several PlugPass windows changing one drive at once: no key is lost", async () => {
  const start = (pc) =>
    new Promise((resolve) => {
      const child = spawn(exe, ["enrol-windows", drive], { env: envOf(pc) });
      child.on("exit", resolve);
      child.stdin.end("fake-password\r\n");
    });
  assert.deepEqual(await Promise.all(more.map(start)), [0, 0, 0]);
  assert.deepEqual(
    readList(drive)
      .map((e) => e.name)
      .sort(),
    pcs.map((p) => p.name),
  );
  for (const pc of pcs) assert.ok(signsIn(pc), pc.name);
});
