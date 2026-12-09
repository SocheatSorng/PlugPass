// Docs drift (phase 10): what README.md, docs/user-guide.md and CHANGELOG.md tell people must match
// the code. Convention in the user guide: PlugPass's own buttons and messages are **bold** (each must
// be text in the helper app or the extension); browser and Windows UI is *italic* (not checked).
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (...p) => readFileSync(join(root, ...p), "utf8");
const DOCS = ["README.md", "docs/user-guide.md", "CHANGELOG.md"];
const guide = read("docs", "user-guide.md");
const version = JSON.parse(read("package.json")).version;

// Every piece of text the person can see: the helper app's C# and the extension.
const code = [
  ...readdirSync(join(root, "host", "src")).map((f) => read("host", "src", f)),
  ...readdirSync(join(root, "extension", "src")).map((f) => read("extension", "src", f)),
  read("extension", "picker.html"),
].join("\n");

// "**Back up...**" in a doc; the text without markup, as one line.
function boldPhrases(md) {
  const prose = md.replace(/```[\s\S]*?```/g, "").replace(/`[^`]*`/g, "");
  return [...prose.matchAll(/\*\*([^*]+)\*\*/g)].map((m) => m[1].replace(/\s+/g, " ").trim());
}

// GitHub's heading anchors: lower case, punctuation dropped, spaces to dashes.
function anchors(md) {
  return new Set(
    [...md.matchAll(/^#{1,6} (.+)$/gm)].map((m) =>
      m[1]
        .toLowerCase()
        .replace(/[^\p{L}\p{N} -]/gu, "")
        .replace(/ /g, "-"),
    ),
  );
}

test("every relative link and #anchor in the docs resolves", () => {
  for (const doc of DOCS) {
    const md = read(doc);
    for (const [, target] of md.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^[a-z]+:/.test(target)) continue; // https:, mailto:
      const [file, anchor] = target.split("#");
      const path = file ? join(root, dirname(doc), file) : join(root, doc);
      assert.ok(existsSync(path), `${doc}: ${target}`);
      if (anchor) {
        assert.ok(anchors(readFileSync(path, "utf8")).has(anchor), `${doc}: #${anchor}`);
      }
    }
  }
});

test("every bold button and message in the user guide is text in the app", () => {
  const phrases = boldPhrases(guide);
  assert.ok(phrases.length > 30, "the guide names the buttons it means");
  const missing = phrases.filter((p) => !code.includes(p.replace(/\.$/, "")));
  assert.deepEqual(missing, []);
});

test("the README's bold buttons are text in the app too", () => {
  const missing = boldPhrases(read("README.md")).filter((p) => !code.includes(p));
  assert.deepEqual(missing, []);
});

test("the limits the guide quotes are the ones in the code", () => {
  const constant = (file, name) => {
    const src = read("host", "src", file);
    const at = src.indexOf(`const int ${name} = `);
    assert.ok(at >= 0, `${file}: ${name}`);
    return String(parseInt(src.slice(at + `const int ${name} = `.length), 10));
  };
  const claims = [
    [`at least ${constant("KeyFile.cs", "MinPinLength")} characters`, "PIN length"],
    [`at least ${constant("KeyFile.cs", "MinDigitPinLength")} if it is only digits`, "digit PIN"],
    [`${constant("KeyFile.cs", "MaxWrongPins")} wrong PINs`, "wrong PINs"],
    [`at least ${constant("Passphrase.cs", "MinLength")} characters`, "passphrase length"],
    [`${constant("CreateVaultForm.cs", "Seconds")} seconds`, "clipboard"],
    [`up to ${constant("VaultUnlock.cs", "MaxWaitSeconds")} seconds`, "passphrase back-off"],
    [`on ${constant("SiteCheck.cs", "GoneFailDays")} different days`, "site checks: failed days"],
    [`at least ${constant("SiteCheck.cs", "GoneSpanDays")} days`, "site checks: span"],
    [`every ${constant("SiteCheck.cs", "WeeklyDays")} days`, "site checks: weekly"],
  ];
  for (const [text, what] of claims) {
    assert.ok(guide.includes(text), `${what}: the guide should say "${text}"`);
  }
  assert.ok(guide.includes("25 letters and digits"));
  assert.match(read("host", "src", "Backup.cs"), /A recovery code has 25 letters and digits/);
});

test("file names and the release zip in the docs are the ones PlugPass uses", () => {
  for (const doc of DOCS) {
    const md = read(doc);
    for (const [, name] of md.matchAll(/PlugPass-(\d+\.\d+\.\d+)\.zip/g)) {
      if (doc !== "CHANGELOG.md") assert.equal(name, version, `${doc}: PlugPass-${name}.zip`);
    }
  }
  for (const literal of [
    '"PlugPass-backup-"',
    '".ppbackup"',
    '"plugpass.ppvault"',
    '"plugpass.ppsites"',
    '"Programs"',
    '"extension"',
  ]) {
    assert.ok(code.includes(literal), literal);
  }
  for (const text of [
    "PlugPass-backup-<date>.ppbackup",
    "PlugPass\\plugpass.ppvault",
    "PlugPass\\plugpass.ppsites",
    "%LOCALAPPDATA%\\Programs\\PlugPass\\extension",
  ]) {
    assert.ok(guide.includes(text), text);
  }
  // The CSV notice the guide quotes, word for word.
  assert.match(
    read("host", "src", "CsvImport.cs"),
    / now: it holds your passwords in plain text\./,
  );
});

test("README commands exist: build, lint and test scripts and npm scripts", () => {
  const readme = read("README.md");
  const blocks = [...readme.matchAll(/```powershell\n([\s\S]*?)```/g)].map((m) => m[1]);
  assert.ok(blocks.length > 0);
  for (const line of blocks.join("\n").split("\n")) {
    const cmd = line.replace(/#.*$/, "").trim();
    if (!cmd) continue;
    const script = /^\.\\(\S+\.ps1)/.exec(cmd);
    if (script) assert.ok(existsSync(join(root, script[1])), cmd);
    else assert.match(cmd, /^(npm (ci|audit)|pre-commit install)$/, cmd);
  }
  assert.ok(readme.includes("docs/user-guide.md"), "the README points to the guide");
});
