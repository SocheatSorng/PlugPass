// The logic behind "Saved logins..." in PlugPass setup (phase 7 task 6), driven through the test
// build: creating the vault (VaultSetup.Create, also used by vault-create), search and the site box
// (the phase 6 spike import was removed in phase 10). The windows themselves are
// checked by screenshots (winforms-ui-designer). A folder stands in for the drive; data is fake.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const out = fileURLToPath(new URL("./out/node-saved-logins", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";
const PASS = "saved logins passphrase";

function cli(args, lines = []) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home },
    timeout: 60000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

let drives = 0;
function newVault() {
  const root = join(out, `drive${++drives}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  const r = cli(["vault-create", root], [PIN, PASS]);
  assert.equal(r.code, 0, r.err);
  return root;
}

const entries = (root) => {
  const r = cli(["vault-list", root], [`pin:${PIN}`]);
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out).entries;
};

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("search finds a site or username, any case, sorted by site then username", () => {
  const root = newVault();
  for (const [site, user] of [
    ["https://github.com", "zoe"],
    ["https://github.com", "alice"],
    ["https://example.com", "Alice.Smith"],
    ["https://bank.example", "bob"],
  ]) {
    assert.equal(cli(["vault-add", root], [`pin:${PIN}`, site, user, `pw-${user}`]).code, 0);
  }
  const search = (q) => {
    const r = cli(["vault-search", root], [`pin:${PIN}`, q]);
    assert.equal(r.code, 0, r.err);
    return JSON.parse(r.out).entries.map((e) => `${e.origin} ${e.username}`);
  };
  assert.deepEqual(search(""), [
    "https://bank.example bob",
    "https://example.com Alice.Smith",
    "https://github.com alice",
    "https://github.com zoe",
  ]);
  assert.deepEqual(search("GIT"), ["https://github.com alice", "https://github.com zoe"]);
  assert.deepEqual(search("alice"), [
    "https://example.com Alice.Smith",
    "https://github.com alice",
  ]);
  assert.deepEqual(search("  example  "), [
    "https://bank.example bob",
    "https://example.com Alice.Smith",
  ]);
  assert.deepEqual(search("nothing like it"), []);
});

test("the site box: what the person types becomes the origin the browser reports", () => {
  const cases = {
    "github.com": "https://github.com",
    "  https://GitHub.com/login?next=/  ": "https://github.com",
    "https://example.com:8443/": "https://example.com:8443",
    "https://example.com:443": "https://example.com",
    "bücher.example": "https://xn--bcher-kva.example",
    "http://example.com": "http://example.com",
    "https://user@example.com": "https://user@example.com", // userinfo: left as typed, then refused
    "": "",
  };
  const r = spawnSync(exe, ["site-normalize"], {
    input: Object.keys(cases)
      .map((k) => `${k}\r\n`)
      .join(""),
    timeout: 60000,
  });
  assert.equal(r.status, 0, r.stderr.toString());
  const lines = r.stdout.toString().split(/\r?\n/);
  Object.values(cases).forEach((want, i) => assert.equal(lines[i], want, Object.keys(cases)[i]));
  // The normalized http:// site is still refused by the vault.
  const root = newVault();
  assert.equal(cli(["vault-add", root], [`pin:${PIN}`, "http://example.com", "u", "pw-x"]).code, 7);
});

test("creating: passphrase rules, a wrong PIN and an existing vault are refused", () => {
  const root = join(out, "drive-create");
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.match(cli(["vault-create", root], [PIN, "password1234"]).err, /most common/);
  const wrong = cli(["vault-create", root], ["wrong-pin-1", PASS]);
  assert.equal(wrong.code, 3);
  assert.match(wrong.err, /Wrong PIN\. 7 tries left/);
  assert.ok(!existsSync(join(root, "PlugPass", "plugpass.ppvault")));
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 7);
});

test("the phase 6 spike code is gone; leftover spike files on this PC are never touched", () => {
  assert.ok(!existsSync(new URL("../host/src/SpikeImport.cs", import.meta.url)));
  const leftovers = ["spike-logins.bin", "spike-master.bin"].map((f) => join(home, f));
  for (const f of leftovers) writeFileSync(f, "left over from phase 1 / phase 6");
  const root = newVault();
  assert.equal(cli(["vault-import-spike", root], [`pin:${PIN}`]).code, 2, "no such command");
  assert.deepEqual(entries(root), []);
  for (const f of leftovers) assert.ok(existsSync(f), `${f} left for the owner to delete`);
  // Neither build carries the spike paths (.NET keeps string literals as UTF-16).
  for (const program of [exe, realExe]) {
    const text = readFileSync(program).toString("utf16le");
    for (const s of ["spike-logins", "spike logins", "phase 6"]) {
      assert.ok(!text.includes(s), `${program} has "${s}"`);
    }
  }
  for (const f of leftovers) rmSync(f);
});

// Checkpoint B review fixes.

test("Windows locking while an edit dialog is open closes both windows and clears the vault key", () => {
  const root = newVault();
  assert.equal(
    cli(["vault-add", root], [`pin:${PIN}`, "https://github.com", "ivy", "pw-ivy"]).code,
    0,
  );
  const r = cli(["vault-window-lock-test", root], [`pin:${PIN}`]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(r.out.trim(), "edit-open True vault-locked True windows-left 0");
});

test("the passphrase copy is kept out of clipboard history, cloud sync and monitors", () => {
  const r = spawnSync(exe, ["clipboard-formats"], { timeout: 60000 });
  assert.equal(r.status, 0, r.stderr.toString());
  const formats = r.stdout.toString().trim().split(/\r?\n/);
  for (const f of [
    "UnicodeText",
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
  ]) {
    assert.ok(formats.includes(f), `${f} missing: ${formats}`);
  }
});

test("the real build has none of the saved-logins test commands", () => {
  const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
  for (const args of [["clipboard-formats"], ["site-normalize"], ["vault-window-lock-test", out]]) {
    const r = spawnSync(realExe, args, { input: "x\r\n", timeout: 60000 });
    assert.equal(r.status, 2, args[0]);
  }
});
