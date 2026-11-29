// Upgrading to this version (phase 10). The old builds are compiled from git history into tests/out
// (test builds, so PLUGPASS_HOME and folders standing in for drives keep everything away from the
// real PC); each writes a drive key, security keys, a vault, a backup and a Windows sign-in
// enrolment the way it did then, and this build must read all of it unchanged. The PC halves are
// DPAPI-bound, so the data is made fresh on each run instead of being committed as fixtures.
// Everything is fake: PINs, passphrases, logins and the Windows password.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { deleteRegKey, testRegKey } from "./winlib.js";
import { withVersion } from "../extension/src/protocol.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const exe = join(root, "bin", "test", "PlugPass.exe");
const out = join(root, "tests", "out", "upgrade");
const EXT = "chrome-extension://amppkfbnjicgeeakigkmafdllhknaigl/";
const PIN = "correct-horse-1";
const PASS = "upgrade pässphrase for tests";
const FAKE_WINDOWS_PASSWORD = "fake-windows-pw-1";
const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
const RELOAD = "Reload the PlugPass extension in your browser's extensions page.";

// The releases people may upgrade from: 0.3.0 as installed (Google + Windows sign-in), and the
// phase 7-9 builds that added the vault and backups (all still called 0.3.0).
const OLD = [
  { name: "0.3.0", commit: "c9de9b5", vault: false, backup: false },
  { name: "phase7", commit: "c2aca3f", vault: true, backup: false },
  { name: "phase8", commit: "8591576", vault: true, backup: false },
  { name: "phase9", commit: "c9fd2f0", vault: true, backup: true },
];

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const fromB64u = (s) => Buffer.from(s, "base64url");
const sha256 = (data) => createHash("sha256").update(data).digest();

// Compiles host/src (and host/data, extension/) of an old commit into <out>/<name>/.
function buildOld({ name, commit }) {
  const dir = join(out, name);
  const src = join(dir, "src");
  mkdirSync(src, { recursive: true });
  const known = spawnSync("git", ["cat-file", "-e", `${commit}^{commit}`], { cwd: root });
  assert.equal(known.status, 0, `commit ${commit} missing: CI must check out the full history`);
  // In this branch's own history, not just somewhere on this PC (a rewritten or local-only commit
  // would pass here and fail in a fresh clone on CI).
  const inHistory = spawnSync("git", ["merge-base", "--is-ancestor", commit, "HEAD"], {
    cwd: root,
  });
  assert.equal(inHistory.status, 0, `commit ${commit} isn't in this branch's history`);
  const archive = spawnSync("git", ["archive", "--format=tar", commit, "host", "extension"], {
    cwd: root,
    maxBuffer: 256 * 1024 * 1024,
  });
  assert.equal(archive.status, 0, archive.stderr.toString());
  const tar = join(process.env.WINDIR, "System32", "tar.exe"); // not Git's GNU tar
  const untar = spawnSync(tar, ["-x", "-f", "-", "-C", src], { input: archive.stdout });
  assert.equal(untar.status, 0, untar.stderr.toString());
  const sources = readdirSync(join(src, "host", "src"))
    .filter((f) => f.endsWith(".cs"))
    .map((f) => join(src, "host", "src", f));
  const data = join(src, "host", "data");
  const resources = ["common-passwords.txt", "eff-short-words.txt"]
    .filter((f) => existsSync(join(data, f)))
    .map((f) => `/resource:${join(data, f)},PlugPass.${f}`);
  const csc = join(process.env.WINDIR, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
  const refs = ["System", "System.Core", "System.Security", "System.Drawing"]
    .concat(["System.Windows.Forms", "System.Web.Extensions"])
    .map((r) => `/r:${r}.dll`);
  const built = spawnSync(csc, [
    "/nologo",
    "/target:winexe",
    "/optimize+",
    "/platform:anycpu",
    "/define:TESTHOOKS",
    `/out:${join(dir, "PlugPass.exe")}`,
    ...refs,
    ...resources,
    ...sources,
  ]);
  assert.equal(built.status, 0, built.stdout.toString());
  // The installer looks for extension\ next to the exe.
  spawnSync("cmd", ["/c", "move", join(src, "extension"), join(dir, "extension")]);
  return join(dir, "PlugPass.exe");
}

function cli(program, home, args, lines = [], env = {}) {
  const r = spawnSync(program, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home, ...env },
    timeout: 120000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

function frame(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32LE(body.length);
  return Buffer.concat([len, body]);
}

// One request as the browser sends it, answered with the PIN. Returns { reply, log }.
function send(program, home, drive, request) {
  const r = spawnSync(program, [EXT, "--auto-approve", "--no-drive-scan", "--key-dir", drive], {
    input: frame(request),
    env: { ...process.env, PLUGPASS_HOME: home, PLUGPASS_TEST_PIN: PIN },
    timeout: 60000,
  });
  const reply =
    r.stdout.length >= 4
      ? JSON.parse(r.stdout.subarray(4, 4 + r.stdout.readUInt32LE(0)).toString("utf8"))
      : null;
  const log = r.stderr
    .toString()
    .split(/\r?\n/)
    .filter((l) => /^(pin|notice):/.test(l));
  return { reply, log };
}

function createRequest(user, resident) {
  return {
    type: "create",
    origin: "https://webauthn.io",
    options: {
      rp: { id: "webauthn.io", name: "WebAuthn.io" },
      user: { id: b64u(Buffer.from(user)), name: `${user}@example.com`, displayName: user },
      challenge: b64u(randomBytes(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: resident
        ? { residentKey: "required", userVerification: "required" }
        : { userVerification: "discouraged", residentKey: "discouraged" },
    },
  };
}

function getRequest(credIds) {
  return {
    type: "get",
    origin: "https://webauthn.io",
    options: {
      rpId: "webauthn.io",
      challenge: b64u(randomBytes(32)),
      allowCredentials: credIds.map((id) => ({ type: "public-key", id })),
      userVerification: "preferred",
    },
  };
}

// The credential's public key from a registration reply (attested credential data, COSE EC2).
function publicKeyOf(reply) {
  assert.equal(reply.status, "ok", JSON.stringify(reply));
  return createPublicKey({
    key: fromB64u(reply.credential.response.publicKey),
    format: "der",
    type: "spki",
  });
}

function checkSigned(reply, req, publicKey) {
  assert.equal(reply.status, "ok", JSON.stringify(reply));
  const r = reply.credential.response;
  const authData = fromB64u(r.authenticatorData);
  const clientDataJSON = fromB64u(r.clientDataJSON);
  assert.deepEqual(authData.subarray(0, 32), sha256("webauthn.io"));
  assert.equal(JSON.parse(clientDataJSON.toString("utf8")).challenge, req.options.challenge);
  const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
  assert.ok(verify("sha256", signed, publicKey, fromB64u(r.signature)), "signature verifies");
}

const made = new Map(); // name -> what the old build wrote
const regKeys = [];

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  for (const old of OLD) {
    const oldExe = buildOld(old);
    const home = join(out, old.name, "home");
    const drive = join(out, old.name, "drive");
    mkdirSync(home, { recursive: true });
    mkdirSync(drive, { recursive: true });
    const regKey = testRegKey();
    regKeys.push(regKey);
    const w = { oldExe, home, drive, regKey };
    assert.equal(cli(oldExe, home, ["create-key", drive], [PIN, PIN]).code, 0);
    const plain = send(oldExe, home, drive, createRequest("upgrade-user", false)).reply;
    w.plain = { id: plain.credential.id, publicKey: publicKeyOf(plain) };
    const passkey = send(oldExe, home, drive, createRequest("upgrade-passkey", true)).reply;
    w.passkey = { id: passkey.credential.id, publicKey: publicKeyOf(passkey) };
    if (old.vault) {
      assert.equal(cli(oldExe, home, ["vault-create", drive], [PIN, PASS]).code, 0);
      const add = cli(
        oldExe,
        home,
        ["vault-add", drive],
        [`pin:${PIN}`, "https://example.com", "upgrade@example.com", "fake-pw-1"],
      );
      assert.equal(add.code, 0, add.err);
    }
    if (old.backup) {
      const folder = join(out, old.name, "backups");
      mkdirSync(folder, { recursive: true });
      const b = cli(oldExe, home, ["vault-backup", drive, folder], [`pin:${PIN}`]);
      assert.equal(b.code, 0, b.err);
      w.backupCode = /^code (\S+)/m.exec(b.out)[1];
      w.backupFile = /^file (.+)$/m.exec(b.out)[1].trim();
    }
    const enrol = cli(oldExe, home, ["enrol-windows", drive], [FAKE_WINDOWS_PASSWORD], {
      PLUGPASS_TEST_REGKEY: regKey,
    });
    assert.equal(enrol.code, 0, enrol.err);
    made.set(old.name, w);
  }
});

after(() => {
  for (const k of regKeys) deleteRegKey(k);
  rmSync(out, { recursive: true, force: true });
});

for (const old of OLD) {
  test(`${old.name}: this build reads the drive key and signs with its security keys`, () => {
    const w = made.get(old.name);
    assert.match(cli(exe, w.home, ["key-info", w.drive]).out, /this-pc/);
    const req = getRequest([w.plain.id]);
    checkSigned(send(exe, w.home, w.drive, req).reply, req, w.plain.publicKey);
    const discover = getRequest([]);
    const found = send(exe, w.home, w.drive, discover).reply;
    assert.equal(found.credential.id, w.passkey.id, "passkey found on the drive");
    checkSigned(found, discover, w.passkey.publicKey);
    assert.match(cli(exe, w.home, ["unlock-check", w.drive], [PIN]).out, /^ok passkeys 1 /);
  });

  test(`${old.name}: the Windows sign-in enrolment still signs in`, () => {
    const w = made.get(old.name);
    const r = cli(exe, w.home, ["windows-check", w.drive], [], { PLUGPASS_TEST_REGKEY: w.regKey });
    assert.equal(r.code, 0, r.err);
    assert.ok(r.out.includes(`password-length ${FAKE_WINDOWS_PASSWORD.length}`), r.out);
  });

  if (old.vault) {
    test(`${old.name}: the saved logins open with the PIN and with the passphrase`, () => {
      const w = made.get(old.name);
      for (const open of [`pin:${PIN}`, `passphrase:${PASS}`]) {
        const r = cli(exe, w.home, ["vault-list", w.drive], [open]);
        assert.equal(r.code, 0, r.err);
        const { entries } = JSON.parse(r.out);
        assert.deepEqual(
          entries.map((e) => [e.origin, e.username, e.password]),
          [["https://example.com", "upgrade@example.com", "fake-pw-1"]],
        );
      }
      // ...and this build's changes are kept: add one, list two.
      const add = cli(
        exe,
        w.home,
        ["vault-add", w.drive],
        [`pin:${PIN}`, "https://example.org", "new@example.org", "fake-pw-2"],
      );
      assert.equal(add.code, 0, add.err);
      const two = JSON.parse(cli(exe, w.home, ["vault-list", w.drive], [`pin:${PIN}`]).out);
      assert.equal(two.entries.length, 2);
    });
  }

  if (old.backup) {
    test(`${old.name}: its backup file opens with its recovery code`, () => {
      const w = made.get(old.name);
      const r = cli(exe, w.home, ["backup-read", w.backupFile], [w.backupCode]);
      assert.equal(r.code, 0, r.err);
      assert.deepEqual(
        JSON.parse(r.out).entries.map((e) => e.username),
        ["upgrade@example.com"],
      );
    });
  }
}

test("a 6-digit PIN set with 0.3.0 keeps working; a new short all-digit PIN is refused", () => {
  const w = made.get("0.3.0");
  const drive = join(out, "0.3.0", "digit-drive");
  mkdirSync(drive, { recursive: true });
  assert.equal(cli(w.oldExe, w.home, ["create-key", drive], ["123456", "123456"]).code, 0);
  assert.match(cli(exe, w.home, ["unlock-check", drive], ["123456"]).out, /^ok /);
  const weak = cli(exe, w.home, ["change-pin", drive], ["123456", "654321", "654321"]);
  assert.equal(weak.code, 7, weak.err);
  assert.match(cli(exe, w.home, ["unlock-check", drive], ["123456"]).out, /^ok /, "unchanged");
  assert.equal(cli(exe, w.home, ["change-pin", drive], ["123456", PIN, PIN]).code, 0);
  assert.match(cli(exe, w.home, ["unlock-check", drive], [PIN]).out, /^ok /);
});

test("installing over 0.3.0 while the browser runs its helper: new exe in, old one cleaned later", async () => {
  const w = made.get("0.3.0");
  const home = join(out, "install-home");
  mkdirSync(home, { recursive: true });
  const installDir = join(home, "Programs", "PlugPass");
  const installedExe = join(installDir, "PlugPass.exe");
  assert.equal(cli(w.oldExe, home, ["install", "--quiet"]).code, 0);
  assert.equal(cli(installedExe, home, ["version"]).out.trim(), "PlugPass 0.3.0");

  const busy = spawn(installedExe, [EXT], { env: { ...process.env, PLUGPASS_HOME: home } });
  let exited = false;
  busy.on("exit", () => (exited = true));
  await sleep(700);
  try {
    const r = cli(exe, home, ["install", "--quiet"]);
    assert.equal(r.code, 0, r.err);
    assert.equal(cli(installedExe, home, ["version"]).out.trim(), `PlugPass ${version}`);
    const reg = JSON.parse(readFileSync(join(home, "registry.json"), "utf8"));
    const entry = reg["Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\PlugPass"];
    assert.equal(entry.DisplayVersion, version);
    assert.equal(exited, false, "the browser's helper was left running");
    const manifest = JSON.parse(readFileSync(join(installDir, "extension", "manifest.json")));
    assert.equal(manifest.version, version, "the extension folder was updated too");
    const oldCopies = () => readdirSync(installDir).filter((f) => f.startsWith("PlugPass.old-"));
    assert.equal(oldCopies().length, 1, "old exe moved aside while in use");
    // The per-user install never touches the sign-in tile (Program Files, HKLM).
    assert.equal(existsSync(join(home, "ProgramFiles")), false);
    assert.equal(existsSync(join(home, "registry-machine.json")), false);
  } finally {
    busy.stdin.end();
    await new Promise((resolve) => (exited ? resolve() : busy.on("exit", resolve)));
  }
  // The next start of the installed copy removes the moved-aside one.
  assert.equal(cli(installedExe, home, ["version"]).code, 0);
  const left = readdirSync(installDir).filter((f) => f.startsWith("PlugPass.old-"));
  assert.deepEqual(left, []);
  assert.equal(cli(exe, home, ["uninstall", "--quiet"]).code, 0);
});

test("a stale extension (older or no version) gets the reload line in the PIN window", () => {
  const w = made.get("phase9");
  const ask = (extVersion) => {
    const req = getRequest([w.plain.id]);
    const request = extVersion === undefined ? req : withVersion(req, extVersion);
    const { reply, log } = send(exe, w.home, w.drive, request);
    assert.equal(reply.status, "ok");
    return log.filter((l) => l.startsWith("notice:"));
  };
  assert.deepEqual(ask(version), [], "matching versions: no notice");
  assert.deepEqual(ask(undefined), [`notice:${RELOAD}`], "0.3.0 extensions send no version");
  assert.deepEqual(ask("0.2.0"), [`notice:${RELOAD}`], "an older extension");
});

test("the extension sends its manifest version with every request to the helper", () => {
  assert.deepEqual(withVersion({ type: "get", seq: 3 }, "1.2.3"), {
    type: "get",
    seq: 3,
    extVersion: "1.2.3",
  });
  const src = readFileSync(join(root, "extension", "src", "background.js"), "utf8");
  assert.match(src, /const VERSION = chrome\.runtime\.getManifest\(\)\.version;/);
  assert.match(src, /port\.postMessage\(withVersion\(/);
  assert.match(src, /sendNativeMessage\(\s*HOST_NAME,\s*withVersion\(/);
});
