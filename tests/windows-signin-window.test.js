// Phase 12 task 4: the Windows sign-in window with its list of PCs, driven through the test build's
// windows-window-test (the real window, off-screen, real button clicks). Throwaway registry keys stand in
// for PCs, folders for drives, and a fake "Program Files" holds the tile. Passwords are fake. How the
// window looks is checked by screenshots (tools/ui-harness/windows-signin.ps1).
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { testRegKey, signInValues, deleteRegKey } from "./winlib.js";
import { buildList, listPath, readList, writeList } from "./winkeys.js";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/windows-signin-window", import.meta.url));
const drive = join(out, "usb");
const pcA = { reg: testRegKey(), name: "PC-A" };
const pcB = { reg: testRegKey(), name: "PC-B" };
const PASSWORD = "fake-password";

const envOf = (pc) => ({
  ...process.env,
  PLUGPASS_HOME: join(out, `home-${pc.name}`), // each PC has its own "Program Files"
  PLUGPASS_TEST_REGKEY: pc.reg,
  PLUGPASS_TEST_PCNAME: pc.name,
});
const halves = (pc) => signInValues(pc.reg);

// Opens the window on that PC and does the steps, one after another. Returns what the window shows after
// opening and after each step. Steps: "turn-on <password>", "turn-off", "turn-off-all", "remove <n>" (the
// n-th line of the list), "answer yes|no" (to the questions that follow).
function use(pc, steps = [], root = drive) {
  const r = spawnSync(exe, ["windows-window-test", root ?? "none"], {
    env: envOf(pc),
    input: steps.map((s) => `${s}\r\n`).join(""),
    timeout: 60000,
  });
  assert.equal(r.status, 0, r.stderr.toString());
  const shown = r.stdout
    .toString("utf8")
    .trim()
    .split(/\r?\n/)
    .map((l) => JSON.parse(l));
  assert.equal(shown.length, steps.length + 1);
  return shown;
}
const last = (shown) => shown[shown.length - 1];
const rows = (shown) => shown.pcs.map((p) => [p.name, p.thisPc, p.remove]);
const entry = (name) => ({ id: randomBytes(16), k: randomBytes(32), name });

beforeEach(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(drive, { recursive: true });
});
after(() => {
  rmSync(out, { recursive: true, force: true });
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
});

test("turn on, update and turn off on two PCs: the list follows, this PC first", () => {
  const [empty, on, updated] = use(pcA, [`turn-on ${PASSWORD}`, `turn-on ${PASSWORD}`]);
  assert.match(empty.status, /off on this PC for this drive/);
  assert.deepEqual(empty.pcs, []);
  assert.equal(empty.turnOn, "Turn on");
  assert.equal(empty.focus, "password");
  assert.match(empty.warning, /will be able to sign in to this PC/);
  assert.equal(empty.turnOff, false);
  assert.match(on.status, /ON for this drive/);
  assert.equal(on.turnOn, "Update");
  assert.equal(on.turnOff, true);
  assert.deepEqual(rows(on), [["PC-A", true, false]]);
  assert.deepEqual(rows(updated), [["PC-A", true, false]]);
  const [before, both, off] = use(pcB, [`turn-on ${PASSWORD}`, "turn-off"]);
  assert.match(
    before.status,
    /off on this PC for this drive/,
    "PC A's key doesn't make it ON here",
  );
  assert.equal(before.turnOff, false);
  assert.deepEqual(rows(before), [["PC-A", false, true]]);
  assert.match(both.warning, /every PC in this list/);
  assert.deepEqual(rows(both), [
    ["PC-B", true, false],
    ["PC-A", false, true],
  ]);
  assert.deepEqual(rows(off), [["PC-A", false, true]]);
  assert.match(last(use(pcA)).status, /ON for this drive/);
});

test("a wrong password changes nothing", () => {
  const r = last(use(pcA, ["turn-on wrong"]));
  assert.match(r.message, /isn't the Windows password/);
  assert.equal(existsSync(listPath(drive)), false);
  assert.deepEqual(halves(pcA), []);
});

test("remove another PC: asks first, then removes only that one", () => {
  use(pcB, [`turn-on ${PASSWORD}`]);
  use(pcA, [`turn-on ${PASSWORD}`]);
  const list = readFileSync(listPath(drive));
  const before = halves(pcA);
  const [, , no] = use(pcA, ["answer no", "remove 2"]);
  assert.match(no.asked, /no longer sign in to PC-B/);
  assert.match(no.asked, /Turn off for all drives.*on that PC/);
  assert.equal(no.pcs.length, 2);
  assert.deepEqual(readFileSync(listPath(drive)), list);
  const yes = last(use(pcA, ["remove 2"]));
  assert.deepEqual(rows(yes), [["PC-A", true, false]]);
  assert.match(yes.status, /ON for this drive/);
  assert.deepEqual(halves(pcA), before);
});

test("a name on the drive can't pass for this PC or garble the window", () => {
  writeList(drive, buildList([entry("X (this PC)"), entry("A&B\u202Etxt")]));
  const r = last(use(pcA));
  assert.deepEqual(rows(r), [
    ["X (this PC)", false, true],
    ["A&Btxt", false, true],
  ]);
});

test("8 other PCs: says to remove one first, and removing one makes room", () => {
  writeList(drive, buildList(Array.from({ length: 8 }, (_, i) => entry(`PC-${i}`))));
  const [full, room, on] = use(pcA, ["remove 1", `turn-on ${PASSWORD}`]);
  assert.match(full.status, /8 PCs.*Remove one first/);
  assert.equal(full.turnOn, null);
  assert.equal(full.focus, "Close", "Enter never starts removing a PC");
  assert.equal(room.turnOn, "Turn on");
  assert.equal(room.pcs.length, 7);
  assert.equal(on.pcs.length, 8);
  assert.equal(on.pcs[0].thisPc, true);
});

test("a damaged list is replaced only after a warning about old copies", () => {
  use(pcA, [`turn-on ${PASSWORD}`]);
  const bad = readFileSync(listPath(drive)).subarray(0, 50);
  writeList(drive, bad);
  const [shown, , no] = use(pcA, ["answer no", `turn-on ${PASSWORD}`]);
  assert.match(shown.status, /damaged/);
  assert.match(no.asked, /other PCs/i);
  assert.match(no.asked, /old copy.*Turn off for all drives/);
  assert.deepEqual(readFileSync(listPath(drive)), bad);
  const yes = last(use(pcA, [`turn-on ${PASSWORD}`]));
  assert.match(yes.status, /ON for this drive/);
  assert.equal(readList(drive).length, 1);
});

test("a list from a newer PlugPass is left alone", () => {
  const newer = buildList([entry("PC-X")]);
  newer[8] = 2;
  writeList(drive, newer);
  const r = last(use(pcA));
  assert.match(r.status, /newer PlugPass/);
  assert.doesNotMatch(r.warning, /Anyone who has this drive/, "it can't sign in here");
  assert.equal(r.turnOn, null);
  assert.deepEqual(readFileSync(listPath(drive)), newer);
});

test("turn off when the drive can't be changed: says this PC is off, and it is", () => {
  use(pcA, [`turn-on ${PASSWORD}`]);
  renameSync(join(drive, "PlugPass"), join(out, "elsewhere"));
  symlinkSync(join(out, "elsewhere"), join(drive, "PlugPass"), "junction");
  const r = last(use(pcA, ["turn-off"]));
  assert.match(r.message, /off on this PC.*key is still on the drive/);
  assert.match(r.status, /off on this PC for this drive/);
  assert.deepEqual(halves(pcA), []);
  assert.equal(r.tile, false, "the sign-in tile goes when no drive uses it");
});

test("pulled out before Turn off: this PC is off all the same, and the window says so", () => {
  use(pcA, [`turn-on ${PASSWORD}`]);
  const off = last(use(pcA, ["unplug", "turn-off"]));
  assert.deepEqual(halves(pcA), [], "the drive, or a copy of it, can't sign in any more");
  assert.equal(off.tile, false);
  assert.match(off.message, /off on this PC.*still on the drive.*isn't plugged in/);
  assert.match(off.status, /can't read this drive/);
});

test("another drive on the same letter: Turn off acts on the drive the window showed", () => {
  const other = join(out, "other");
  mkdirSync(other, { recursive: true });
  use(pcA, [`turn-on ${PASSWORD}`], other);
  const [otherId] = halves(pcA);
  use(pcA, [`turn-on ${PASSWORD}`]);
  const r = last(use(pcA, ["unplug", `plug ${other}`, "turn-off"]));
  assert.deepEqual(halves(pcA), [otherId], "only the shown drive's half goes");
  assert.match(r.status, /ON for this drive/, "the drive there now is still on");
  assert.equal(r.tile, true);
});

test("opened for a drive that is gone: never says off", () => {
  const r = last(use(pcA, [], join(out, "nothing-here")));
  assert.match(r.status, /can't read this drive/);
});

test("a drive that can't be read: the window opens and 'all drives' works", async () => {
  use(pcA, [`turn-on ${PASSWORD}`]);
  const hold = `$f = [IO.File]::Open('${listPath(drive)}', 'Open', 'Read', 'None'); 'held'; [Console]::ReadLine()`;
  const child = spawn("powershell", ["-NoProfile", "-Command", hold]);
  const ended = new Promise((resolve) => child.on("exit", resolve));
  try {
    await new Promise((resolve) => child.stdout.once("data", resolve));
    const [open, off] = use(pcA, ["turn-off-all"]);
    assert.match(open.status, /can't read this drive/);
    assert.equal(open.turnOn, null);
    assert.equal(open.turnOffAll, true);
    assert.match(off.asked, /every PlugPass drive on this PC/);
    assert.deepEqual(halves(pcA), []);
    assert.equal(off.tile, false);
  } finally {
    child.stdin.end("\n");
    await ended;
  }
});

test("without a drive: no list, only 'all drives'", () => {
  use(pcA, [`turn-on ${PASSWORD}`]);
  const [open, off] = use(pcA, ["turn-off-all"], null);
  assert.match(open.status, /on for at least one drive/);
  assert.deepEqual(open.pcs, []);
  assert.equal(open.turnOn, null);
  assert.match(off.status, /is off/);
  assert.deepEqual(halves(pcA), []);
});

test("the window test isn't in the real app", () => {
  assert.equal(
    readFileSync(realExe).includes(Buffer.from("windows-window-test", "utf16le")),
    false,
  );
});
