// Fixes from the phase 12 security review (checkpoint A): what must still hold when the drive or another
// program gets in the way. Throwaway registry keys stand in for PCs, a folder for the drive.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { testRegKey, signInValues, deleteRegKey } from "./winlib.js";
import { buildOld, listPath, oldPath, readList } from "./winkeys.js";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const harness = fileURLToPath(new URL("../bin/test/credprov-harness.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/windows-key-safety", import.meta.url));
const home = join(out, "home");
const drives = join(out, "drives");
const drive = join(drives, "usb");
const pcA = { reg: testRegKey(), name: "PC-A" };
const pcB = { reg: testRegKey(), name: "PC-B" };
// The test build's lock is per PLUGPASS_HOME, so holding it here can't disturb other test files.
const lockName = `Local\\PlugPass-windowskeys-${createHash("sha256").update(home).digest("hex").slice(0, 16)}`;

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
const halves = (pc) => signInValues(pc.reg);

// { usb: "ok" | "none", ... } for every folder in `drives`.
function probe(pc) {
  const r = spawnSync(harness, ["probe", drives], { env: envOf(pc), timeout: 60000 });
  assert.equal(r.status, 0, r.stderr.toString());
  const lines = r.stdout.toString().trim().split(/\r?\n/);
  return Object.fromEntries(lines.map((l) => l.split(" ")));
}

// Another program holding something while `during` runs. `ps` is PowerShell that takes hold of it.
async function whileHeld(ps, during) {
  const child = spawn("powershell", [
    "-NoProfile",
    "-Command",
    `${ps}; 'held'; [Console]::ReadLine()`,
  ]);
  try {
    await new Promise((resolve, reject) => {
      child.stdout.on("data", (d) => d.toString().includes("held") && resolve());
      child.on("exit", () => reject(new Error("the holder ended early")));
    });
    await during();
  } finally {
    child.removeAllListeners("exit");
    child.stdin.end("\n");
    await new Promise((resolve) =>
      child.exitCode === null ? child.on("exit", resolve) : resolve(),
    );
  }
}

beforeEach(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(drive, { recursive: true });
  for (const pc of [pcA, pcB]) assert.equal(run(pc, ["enrol-windows", drive]).code, 0);
});
after(() => {
  rmSync(out, { recursive: true, force: true });
  for (const pc of [pcA, pcB]) deleteRegKey(pc.reg);
});

test("lost drive: 'all drives' works even when the drive in hand can't be read", async () => {
  await whileHeld(`$f = [IO.File]::Open('${listPath(drive)}', 'Open', 'Read', 'None')`, () => {
    const r = run(pcA, ["remove-windows", "--all", drive]);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(halves(pcA), []);
  });
});

test("lost drive: 'all drives' works even when another program holds PlugPass's lock", async () => {
  await whileHeld(`$m = New-Object Threading.Mutex($true, '${lockName}')`, () => {
    const r = run(pcA, ["remove-windows", "--all", drive]);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(halves(pcA), []);
  });
});

test("something else using the lock's name is a clean error, not a crash", async () => {
  const ps = `$e = New-Object Threading.EventWaitHandle($false, 'ManualReset', '${lockName}')`;
  await whileHeld(ps, () => {
    const before = halves(pcA);
    const r = run(pcA, ["enrol-windows", drive]);
    assert.equal(r.code, 6, r.err);
    assert.deepEqual(halves(pcA), before);
  });
});

test("nothing is deleted through a PlugPass folder that is a link, but this PC is still turned off", () => {
  const target = join(out, "somewhere-else");
  renameSync(join(drive, "PlugPass"), target);
  symlinkSync(target, join(drive, "PlugPass"), "junction");
  const list = readFileSync(join(target, "windows.keys"));
  const b = readList(drive).find((e) => e.name === pcB.name);
  writeFileSync(join(target, "windows.key"), buildOld(b));
  assert.equal(run(pcA, ["remove-pc", drive, b.id.toString("hex")]).code, 6);
  assert.equal(run(pcA, ["remove-windows", drive]).code, 6);
  assert.deepEqual(halves(pcA), [], "the PC half goes first");
  assert.deepEqual(readFileSync(join(target, "windows.keys")), list);
  assert.ok(existsSync(join(target, "windows.key")));
});

for (const point of ["windows-half-saved", "windows-list-saved", "windows-old-file-gone"]) {
  test(`an update cut off at ${point} never leaves an old copy of the drive working after Turn off`, () => {
    cpSync(drive, join(drives, "copy"), { recursive: true }); // made before the update
    const cut = { PLUGPASS_TEST_CUT_WRITE: point };
    assert.equal(run(pcA, ["enrol-windows", drive], cut).code, 99);
    assert.equal(probe(pcA).usb, "ok");
    assert.equal(run(pcA, ["remove-windows", drive]).code, 0);
    assert.deepEqual(probe(pcA), { copy: "none", usb: "none" });
    assert.deepEqual(halves(pcA), [], "no half left behind");
    assert.equal(probe(pcB).usb, "ok");
  });

  test(`an update cut off at ${point} is cleaned up by the next Update`, () => {
    const cut = { PLUGPASS_TEST_CUT_WRITE: point };
    assert.equal(run(pcA, ["enrol-windows", drive], cut).code, 99);
    assert.equal(run(pcA, ["enrol-windows", drive]).code, 0);
    const [a] = readList(drive).filter((e) => e.name === pcA.name);
    assert.deepEqual(halves(pcA), [a.id.toString("hex")]);
  });
}

test("an interrupted update on one drive never breaks another drive of this PC", () => {
  const second = join(drives, "second");
  mkdirSync(second, { recursive: true });
  assert.equal(run(pcA, ["enrol-windows", second]).code, 0);
  const cut = { PLUGPASS_TEST_CUT_WRITE: "windows-half-saved" };
  assert.equal(run(pcA, ["enrol-windows", second], cut).code, 99); // `second` still has its old key
  assert.equal(run(pcA, ["enrol-windows", drive]).code, 0);
  assert.equal(run(pcA, ["remove-windows", drive]).code, 0);
  assert.deepEqual(probe(pcA), { second: "ok", usb: "none" });
});

test("removing a PC also removes keys a pulled-out drive left in temporary files", () => {
  const b = readList(drive).find((e) => e.name === pcB.name);
  writeFileSync(oldPath(drive), buildOld(b));
  for (const path of [listPath(drive), oldPath(drive)]) cpSync(path, `${path}.tmp`);
  assert.equal(run(pcA, ["remove-pc", drive, b.id.toString("hex")]).code, 0);
  for (const path of [listPath(drive), oldPath(drive)]) {
    assert.equal(existsSync(`${path}.tmp`), false, path);
  }
  assert.equal(existsSync(oldPath(drive)), false);
});
