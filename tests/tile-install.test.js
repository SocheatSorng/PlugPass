// Installing the Windows sign-in tile with the test build: PLUGPASS_HOME stands in for Program Files
// and a JSON file for HKLM, so the real sign-in screen is never touched.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/tile-install", import.meta.url));
const home = join(out, "home");
const CLSID = "{9170534E-8919-480A-A99A-4EF4979FE7A3}";
const PROVIDER_KEY = `SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\${CLSID}`;
const CLSID_KEY = `SOFTWARE\\Classes\\CLSID\\${CLSID}`;
const dll = join(home, "ProgramFiles", "PlugPass", "PlugPassCredProv.dll");

const run = (args, program = exe) => {
  const r = spawnSync(program, args, { env: { ...process.env, PLUGPASS_HOME: home }, input: "" });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
};
const machine = () => JSON.parse(readFileSync(join(home, "registry-machine.json"), "utf8"));

before(() => {
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("install-tile: DLL in (fake) Program Files, registered as a credential provider", () => {
  const r = run(["install-tile"]);
  assert.equal(r.code, 0, r.err);
  assert.ok(existsSync(dll));
  assert.ok(
    existsSync(join(home, "ProgramFiles", "PlugPass", "PlugPass.exe")),
    "admin-owned copy of the app, elevated from then on",
  );
  const reg = machine();
  assert.equal(reg[PROVIDER_KEY][""], "PlugPass");
  assert.equal(reg[`${CLSID_KEY}\\InprocServer32`][""], dll);
  assert.equal(reg[`${CLSID_KEY}\\InprocServer32`].ThreadingModel, "Apartment");
});

test("install-tile again (update) works", () => {
  assert.equal(run(["install-tile"]).code, 0);
  assert.ok(existsSync(dll));
});

// A stand-in for another PlugPass build's admin-owned copy: an exe with that file version (or none,
// as 0.3.0 had).
function fakeAdminExe(fileVersion) {
  const dir = join(out, "fake-exe");
  mkdirSync(dir, { recursive: true });
  const src = join(dir, "Fake.cs");
  writeFileSync(
    src,
    (fileVersion ? `[assembly: System.Reflection.AssemblyFileVersion("${fileVersion}")]\n` : "") +
      "static class P { static void Main() {} }\n",
  );
  const csc = join(process.env.WINDIR, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
  const exeOut = join(dir, `fake-${fileVersion || "none"}.exe`);
  const r = spawnSync(csc, ["/nologo", `/out:${exeOut}`, src]);
  assert.equal(r.status, 0, r.stdout.toString());
  copyFileSync(exeOut, join(home, "ProgramFiles", "PlugPass", "PlugPass.exe"));
}

test("tile-status: older only when the installed tile's version is lower (no downgrades)", () => {
  assert.equal(run(["tile-status"]).out.trim(), "current");
  fakeAdminExe(null); // 0.3.0 had no file version
  assert.equal(run(["tile-status"]).out.trim(), "older");
  fakeAdminExe("0.3.0.0");
  assert.equal(run(["tile-status"]).out.trim(), "older");
  fakeAdminExe("9.0.0.0");
  assert.equal(run(["tile-status"]).out.trim(), "current", "a newer tile is never offered");
  assert.equal(run(["install-tile"]).code, 0);
  assert.equal(run(["tile-status"]).out.trim(), "current");
});

test("install-tile refuses a DLL that isn't the one this build came with", () => {
  // A program running as the user swapped the DLL in the per-user folder: it must never reach
  // Program Files (the sign-in screen loads it as SYSTEM).
  const src = join(out, "swapped");
  mkdirSync(src, { recursive: true });
  copyFileSync(exe, join(src, "PlugPass.exe"));
  const bytes = readFileSync(join(dirname(exe), "PlugPassCredProv.dll"));
  bytes[bytes.length - 1] ^= 1;
  writeFileSync(join(src, "PlugPassCredProv.dll"), bytes);
  const fresh = join(out, "home-swapped");
  mkdirSync(fresh, { recursive: true });
  const r = spawnSync(join(src, "PlugPass.exe"), ["install-tile"], {
    env: { ...process.env, PLUGPASS_HOME: fresh },
    input: "",
  });
  assert.equal(r.status, 6, r.stderr.toString());
  assert.match(r.stderr.toString(), /isn't the one this PlugPass came with/);
  assert.equal(existsSync(join(fresh, "ProgramFiles", "PlugPass", "PlugPassCredProv.dll")), false);
  const reg = existsSync(join(fresh, "registry-machine.json"))
    ? JSON.parse(readFileSync(join(fresh, "registry-machine.json"), "utf8"))
    : {};
  assert.equal(reg[PROVIDER_KEY], undefined, "not registered");
});

test("install-tile updates while the sign-in screen has the DLL loaded", async () => {
  // LogonUI keeps the tile loaded: a process holding it with LoadLibrary stands in for it.
  const holder = spawn(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      `Add-Type -Name K -Namespace W -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibrary(string p);';` +
        ` if ([W.K]::LoadLibrary($env:TILE_DLL) -eq [IntPtr]::Zero) { exit 3 }; 'loaded'; [Console]::In.ReadToEnd() | Out-Null`,
    ],
    { env: { ...process.env, TILE_DLL: dll } },
  );
  let loaded = false;
  holder.stdout.on("data", (d) => (loaded ||= d.toString().includes("loaded")));
  for (let i = 0; i < 60 && !loaded; i++) await sleep(250);
  try {
    assert.ok(loaded, "the DLL was loaded");
    const r = run(["install-tile"]);
    assert.equal(r.code, 0, r.err);
    assert.ok(existsSync(dll), "the new DLL is in place");
    const dir = join(home, "ProgramFiles", "PlugPass");
    assert.equal(readdirSync(dir).filter((f) => f.startsWith("PlugPassCredProv.old-")).length, 1);
  } finally {
    holder.stdin.end();
    await new Promise((resolve) => holder.on("exit", resolve));
  }
});

test("uninstall-tile: unregistered and files removed", () => {
  const r = run(["uninstall-tile"]);
  assert.equal(r.code, 0, r.err);
  const reg = machine();
  assert.equal(reg[PROVIDER_KEY], undefined);
  assert.equal(reg[`${CLSID_KEY}\\InprocServer32`], undefined);
  assert.equal(existsSync(join(home, "ProgramFiles", "PlugPass")), false);
});

// GitHub's Windows runners run as administrator: there the real build WOULD install the tile, so
// this check only runs unelevated (as on a developer PC). `net session` succeeds only when elevated.
const elevated = spawnSync("net", ["session"], { stdio: "ignore" }).status === 0;

test(
  "the real build refuses without admin rights",
  { skip: elevated && "running as administrator" },
  () => {
    const r = run(["install-tile"], realExe);
    assert.equal(r.code, 9, r.err);
    assert.equal(run(["windows-setup", "Q:", "nobody"], realExe).code === 0, false);
  },
);
