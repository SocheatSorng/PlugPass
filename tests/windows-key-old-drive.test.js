// Drives set up with PlugPass 1.1.1 or older (one PC, windows.key) keep working, and move to the list
// of PCs only when their own PC turns sign-in on again. Two throwaway registry keys stand in for two
// PCs, a folder for the drive. Passwords are fake; nobody is signed in.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { testRegKey, signInValues, deleteRegKey } from "./winlib.js";
import { buildOld, listPath, oldPath, readList } from "./winkeys.js";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const harness = fileURLToPath(new URL("../bin/test/credprov-harness.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/windows-key-old-drive", import.meta.url));
const home = join(out, "home");
const drives = join(out, "drives");
const drive = join(drives, "usb");
const pcA = { reg: testRegKey(), name: "OLD-PC" };
const pcB = { reg: testRegKey(), name: "NEW-PC" };

const envOf = (pc, extra) => ({
  ...process.env,
  PLUGPASS_HOME: home,
  PLUGPASS_TEST_REGKEY: pc.reg,
  PLUGPASS_TEST_PCNAME: pc.name,
  ...extra,
});
function run(pc, args, extra) {
  const r = spawnSync(exe, args, {
    env: envOf(pc, extra),
    input: "fake-password\r\n",
    timeout: 60000,
  });
  return { code: r.status, err: r.stderr.toString() };
}
const enrol = (pc, extra) => run(pc, ["enrol-windows", drive], extra);
const halves = (pc) => signInValues(pc.reg).filter((n) => n.length === 32);

// Whether the tile's reader finds a key for this PC on the drive.
function signsIn(pc) {
  const r = spawnSync(harness, ["probe", drives], { env: envOf(pc), timeout: 60000 });
  assert.equal(r.status, 0, r.stderr.toString());
  return r.stdout.toString().trim() === "usb ok";
}

// A drive PC A set up with 1.1.1: its half in the registry, windows.key on the drive, no list.
beforeEach(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(drive, { recursive: true });
  assert.equal(enrol(pcA).code, 0);
  writeFileSync(oldPath(drive), buildOld(readList(drive)[0]));
  rmSync(listPath(drive));
});
after(() => {
  rmSync(out, { recursive: true, force: true });
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
});

test("a 1.1.1 drive signs in as it is, and reading it changes nothing", () => {
  const before = readFileSync(oldPath(drive));
  assert.ok(signsIn(pcA));
  assert.equal(run(pcA, ["windows-check", drive]).code, 0);
  assert.equal(signsIn(pcB), false);
  assert.deepEqual(readFileSync(oldPath(drive)), before);
  assert.equal(existsSync(listPath(drive)), false);
});

test("Update on its own PC moves the key to the list and removes the old file and half", () => {
  const [oldHalf] = halves(pcA);
  assert.equal(enrol(pcA).code, 0);
  assert.equal(existsSync(oldPath(drive)), false);
  const [entry, ...rest] = readList(drive);
  assert.equal(rest.length, 0);
  assert.equal(entry.name, pcA.name);
  assert.deepEqual(halves(pcA), [entry.id.toString("hex")]);
  assert.notEqual(entry.id.toString("hex"), oldHalf);
  assert.ok(signsIn(pcA));
});

test("another PC turning on, updating and turning off never touches the old file", () => {
  const before = readFileSync(oldPath(drive));
  for (const step of [["enrol-windows"], ["enrol-windows"], ["remove-windows"]]) {
    assert.equal(run(pcB, [...step, drive]).code, 0);
    assert.deepEqual(readFileSync(oldPath(drive)), before, step[0]);
    assert.ok(signsIn(pcA), `the 1.1.1 PC still signs in after ${step[0]} on the other`);
    assert.equal(signsIn(pcB), step[0] === "enrol-windows");
  }
  assert.equal(existsSync(listPath(drive)), false, "an empty list is removed");
});

test("turning off on its own PC removes the old file", () => {
  assert.equal(run(pcA, ["remove-windows", drive]).code, 0);
  assert.equal(existsSync(oldPath(drive)), false);
  assert.deepEqual(halves(pcA), []);
});

// The process ends at each step of the move, as when the drive is pulled out or the power goes.
for (const point of ["windows-half-saved", "windows-list-saved", "windows-old-file-gone"]) {
  test(`cut off at ${point}: still signs in, and Update finishes the job`, () => {
    assert.equal(enrol(pcA, { PLUGPASS_TEST_CUT_WRITE: point }).code, 99);
    assert.ok(signsIn(pcA));
    assert.equal(enrol(pcA).code, 0);
    assert.ok(signsIn(pcA));
    assert.equal(existsSync(oldPath(drive)), false);
    assert.equal(readList(drive).length, 1);
  });
}

test("a drive that can't be written keeps the old key, with nothing left behind", () => {
  const [oldHalf] = halves(pcA);
  mkdirSync(join(`${listPath(drive)}.tmp`, "in-the-way"), { recursive: true });
  const r = enrol(pcA);
  assert.equal(r.code, 6, r.err);
  assert.deepEqual(halves(pcA), [oldHalf], "the unused new half is removed");
  assert.ok(signsIn(pcA));
});
