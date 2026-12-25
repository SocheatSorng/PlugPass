// The release (phase 10): one version everywhere, a changelog entry, and a zip that holds exactly the
// real build. Node reads the zip itself (central directory + raw deflate), independent of the
// .NET code in build.ps1 that wrote it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (...p) => readFileSync(join(root, ...p), "utf8");
const version = JSON.parse(read("package.json")).version;
const zipPath = join(root, "dist", `PlugPass-${version}.zip`);

// { name: Buffer } for every file in a zip (stored or deflated).
function unzip(buf) {
  let eocd = buf.length - 22;
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--;
  assert.ok(eocd >= 0, "end of central directory found");
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const files = new Map();
  for (let i = 0; i < count; i++) {
    assert.equal(buf.readUInt32LE(p), 0x02014b50, "central directory entry");
    const method = buf.readUInt16LE(p + 10);
    const compressed = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const local = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    const data = buf.subarray(start, start + compressed);
    const content = method === 0 ? data : inflateRawSync(data);
    assert.equal(content.length, size, name);
    files.set(name, content);
    p += 46 + nameLen + extraLen + commentLen;
  }
  return files;
}

test("one version everywhere: package.json, the extension manifest and the helper app", () => {
  assert.match(version, /^\d+\.\d+\.\d+$/);
  assert.equal(JSON.parse(read("extension", "manifest.json")).version, version);
  assert.ok(read("host", "src", "Program.cs").includes(`Version = "${version}";`));
  assert.equal(JSON.parse(read("package-lock.json")).version, version);
});

test("CHANGELOG.md has a dated section for this version, newest first", () => {
  const headings = read("CHANGELOG.md").match(/^## .+$/gm);
  assert.ok(headings[0].startsWith(`## ${version} - `), headings[0]);
  assert.match(headings[0], / - \d{4}-\d{2}-\d{2}$/);
});

test("the release zip holds exactly the real exe, the sign-in tile and the extension", () => {
  assert.ok(existsSync(zipPath), "build first: .\\build.ps1");
  const files = unzip(readFileSync(zipPath));
  const extension = execFileSync("git", ["ls-files", "extension"], { cwd: root, encoding: "utf8" })
    .split("\n")
    .filter(Boolean);
  assert.deepEqual(
    [...files.keys()].sort(),
    ["PlugPass.exe", "PlugPassCredProv.dll", ...extension].sort(),
  );
  // Byte for byte the real build, never bin\test.
  assert.deepEqual(files.get("PlugPass.exe"), readFileSync(join(root, "bin", "PlugPass.exe")));
  assert.deepEqual(
    files.get("PlugPassCredProv.dll"),
    readFileSync(join(root, "bin", "PlugPassCredProv.dll")),
  );
  assert.equal(JSON.parse(files.get("extension/manifest.json")).version, version);
});

test("nothing test-only is in the shipped exe or tile", () => {
  const files = unzip(readFileSync(zipPath));
  // .NET keeps string literals as UTF-16; the C++ tile has both kinds.
  const exe = files.get("PlugPass.exe").toString("utf16le");
  for (const s of [
    "PLUGPASS_HOME",
    "PLUGPASS_TEST",
    "vault-backup",
    "--key-dir",
    "--auto-approve",
    "webauthn.io", // the phase 1 test site: the test build only
  ]) {
    assert.ok(!exe.includes(s), `PlugPass.exe contains "${s}"`);
  }
  for (const [name, content] of files) {
    if (name.startsWith("extension/")) {
      assert.ok(!content.toString("utf8").includes("webauthn.io"), name);
    }
  }
  const dll = files.get("PlugPassCredProv.dll");
  for (const s of ["PLUGPASS_KEY_DIR", "PLUGPASS_HOME", "PLUGPASS_TEST"]) {
    assert.ok(!dll.toString("latin1").includes(s), `tile contains "${s}"`);
    assert.ok(!dll.toString("utf16le").includes(s), `tile contains "${s}" (UTF-16)`);
  }
});

test("release.yml: runs on v* tags, checks everything, minimal permissions, pinned actions", () => {
  const yml = read(".github", "workflows", "release.yml");
  assert.match(yml, /tags:\s*\n\s*- "v\*"/);
  assert.match(yml, /^permissions: \{\}$/m, "no permissions by default");
  assert.equal(yml.match(/contents: write/g).length, 1, "write only on the publish job");
  // The job that runs repository code (lint tools, build, tests) has a read-only token; the one
  // that can write checks out nothing and runs no repository scripts.
  // No cache in a release (zizmor cache-poisoning): setup-node caches unless told not to.
  for (const step of yml.split(/\n\s+- name:/).filter((s) => s.includes("actions/setup-node@"))) {
    assert.match(step, /package-manager-cache: false/, "setup-node without a cache");
  }
  assert.doesNotMatch(yml, /actions\/cache@/);
  const [buildJob, publishJob] = yml.split(/\n {2}publish:\n/);
  assert.ok(publishJob, "a separate publish job");
  assert.match(buildJob, /\n {2}build:\n[\s\S]*permissions:\n\s+contents: read\n/);
  assert.match(publishJob, /needs: build/);
  assert.match(publishJob, /contents: write/);
  for (const forbidden of ["actions/checkout", ".ps1", "npm "]) {
    assert.ok(!publishJob.includes(forbidden), `publish job runs ${forbidden}`);
  }
  for (const step of ["lint.ps1", "build.ps1", "test.ps1", "Get-FileHash", "--verify-tag"]) {
    assert.ok(yml.includes(step), step);
  }
  const uses = yml.match(/uses: .+/g);
  assert.ok(uses.length >= 3);
  for (const u of uses) assert.match(u, /@[0-9a-f]{40} # v\d+\.\d+\.\d+$/, u);
  assert.match(yml, /- name: Harden runner\n\s+uses: step-security\/harden-runner@/);
  assert.ok(yml.indexOf("Harden runner") < yml.indexOf("Checkout"), "harden-runner first");
  // Values from the event go through env, never straight into a script.
  assert.doesNotMatch(yml, /run: [^\n]*\$\{\{/);
  for (const block of yml.split(/\n\s+run: \|/).slice(1)) {
    const script = block.split(/\n\s+- name:/)[0];
    assert.doesNotMatch(script, /\$\{\{/, "no expressions inside run scripts");
  }
});
