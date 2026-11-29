// Importing the "Export passwords" CSV of Chrome, Edge or Brave (phase 9 task 3). The fixtures in
// tests/fixtures/csv hold fake logins only; BOM and CRLF variants are made from them here. A folder
// under tests/out stands in for the drive and PLUGPASS_HOME for this PC.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const fixtures = fileURLToPath(new URL("./fixtures/csv", import.meta.url));
const out = fileURLToPath(new URL("./out/node-csv", import.meta.url));
const home = join(out, "home");
const PIN = "correct-horse-1";
const PASS = "vault pässphrase for tests";

function cli(args, lines = []) {
  const r = spawnSync(exe, args, {
    input: lines.map((l) => `${l}\r\n`).join(""),
    env: { ...process.env, PLUGPASS_HOME: home },
    timeout: 120000,
  });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

let count = 0;
function newVault(logins = []) {
  const root = join(out, `drive${++count}`);
  mkdirSync(root, { recursive: true });
  assert.equal(cli(["create-key", root], [PIN, PIN]).code, 0);
  assert.equal(cli(["vault-create", root], [PIN, PASS]).code, 0);
  for (const [origin, username, password] of logins) {
    assert.equal(cli(["vault-add", root], [`pin:${PIN}`, origin, username, password]).code, 0);
  }
  return root;
}
const vaultPath = (root) => join(root, "PlugPass", "plugpass.ppvault");
const list = (root) => {
  const r = cli(["vault-list", root], [`pin:${PIN}`]);
  assert.equal(r.code, 0, r.err);
  return JSON.parse(r.out).entries;
};
const triples = (root) =>
  list(root)
    .map((e) => [e.origin, e.username, e.password])
    .sort();

// A copy of a fixture (or given bytes) in its own folder, as the person's exported file.
function csvFile(name, bytes) {
  const dir = join(out, `csv${++count}`);
  mkdirSync(dir, { recursive: true });
  const file = join(dir, name);
  if (bytes) writeFileSync(file, bytes);
  else copyFileSync(join(fixtures, name), file);
  return file;
}
const crlf = (name) => readFileSync(join(fixtures, name), "utf8").replace(/\n/g, "\r\n");

// Imports and checks that the CSV is still there, byte-for-byte, and no password was printed.
function importCsv(root, file) {
  const bytes = readFileSync(file);
  const mtime = statSync(file).mtimeMs;
  const r = cli(["vault-import-csv", root, file], [`pin:${PIN}`]);
  assert.ok(existsSync(file), "the CSV is still there");
  assert.deepEqual(readFileSync(file), bytes, "the CSV is unchanged");
  assert.equal(statSync(file).mtimeMs, mtime, "the CSV was not touched");
  for (const m of bytes.toString("utf8").matchAll(/fake[-\w ",]*pw[-\w]*/g)) {
    assert.ok(!r.out.includes(m[0]) && !r.err.includes(m[0]), `printed ${m[0]}`);
  }
  return r;
}

before(() => {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
});
after(() => rmSync(out, { recursive: true, force: true }));

test("a Chrome export: https logins are added, the rest skipped and counted", () => {
  const root = newVault();
  const file = csvFile("chrome.csv");
  const r = importCsv(root, file);
  assert.equal(r.code, 0, r.err);
  assert.match(
    r.out,
    /^Added 3\. Skipped 8: 1 already saved, 2 not https, 2 without a username or password, 3 unreadable\.\r?$/m,
  );
  assert.match(r.out, /^Delete chrome\.csv now: it holds your passwords in plain text\.\r?$/m);
  assert.deepEqual(triples(root), [
    ["https://github.com", "alice@example.com", "fake-gh-pw-1"],
    ["https://quoted.example", "carol", 'fake "quoted" pw'],
    ["https://www.example.com:8443", "bob", "fake,with,commas"],
  ]);
});

test("Edge (no note column, CRLF) and Brave (BOM, other column order) import too", () => {
  const root = newVault();
  const edge = importCsv(root, csvFile("edge.csv", crlf("edge.csv")));
  assert.equal(edge.code, 0, edge.err);
  assert.match(edge.out, /^Added 2\.\r?$/m);
  const brave = importCsv(
    root,
    csvFile(
      "brave.csv",
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(crlf("brave.csv"))]),
    ),
  );
  assert.equal(brave.code, 0, brave.err);
  assert.match(brave.out, /^Added 2\.\r?$/m);
  assert.deepEqual(triples(root), [
    ["https://brave.example", "jack", "fake-brave-pw-1"],
    ["https://login.example", "hana", "fake-edge-pw-1"],
    ["https://mixed.case.example", "kim", "fake-brave-pw-2"],
    ["https://shop.example", "ivan", "fake-edge-pw-2"],
  ]);
});

test("a login already on the drive keeps the drive's password; importing again changes nothing", () => {
  const root = newVault([["https://github.com", "alice@example.com", "drive-pw"]]);
  const file = csvFile("chrome.csv");
  const r = importCsv(root, file);
  assert.match(r.out, /^Added 2\. Skipped 9: 2 already saved,/m);
  assert.equal(list(root).find((e) => e.origin === "https://github.com").password, "drive-pw");
  const before = readFileSync(vaultPath(root));
  const again = importCsv(root, file);
  assert.match(again.out, /^Added 0\. Skipped 11: 4 already saved,/m);
  assert.deepEqual(readFileSync(vaultPath(root)), before, "nothing written");
});

test("a Firefox export, a random file, an open quote or an empty file imports nothing", () => {
  const root = newVault([["https://keep.example", "keep", "keep-pw"]]);
  const before = readFileSync(vaultPath(root));
  const files = [
    csvFile("firefox.csv"),
    csvFile("random.csv", randomBytes(4096)),
    csvFile("open-quote.csv", 'name,url,username,password\nx,https://x.example/,u,"never closed\n'),
    csvFile("empty.csv", Buffer.alloc(0)),
    csvFile("header-only-other.csv", "title,website,login,secret\n"),
    csvFile("duplicate-column.csv", "name,url,username,password,url\n"),
  ];
  for (const file of files) {
    const r = importCsv(root, file);
    assert.equal(r.code, 7, `${file}: ${r.err}`);
    assert.match(r.err, /isn't a Chrome, Edge or Brave passwords file/, file);
    assert.equal(r.out, "", file);
  }
  assert.deepEqual(readFileSync(vaultPath(root)), before);
});

test("over 5000 rows or over 10 MB is refused before anything is added", () => {
  const root = newVault();
  const rows = Array.from(
    { length: 5001 },
    (_, i) => `s${i},https://s${i}.example/,u${i},fake-pw-${i}`,
  );
  const many = importCsv(
    root,
    csvFile("many.csv", `name,url,username,password\n${rows.join("\n")}\n`),
  );
  assert.equal(many.code, 7, many.err);
  assert.match(many.err, /more than 5000 logins/);
  const big = importCsv(
    root,
    csvFile("big.csv", `name,url,username,password\n${"x".repeat(10 * 1024 * 1024)}`),
  );
  assert.equal(big.code, 7, big.err);
  assert.match(big.err, /larger than/);
  assert.deepEqual(list(root), []);
});

test("a file of commas (a huge row) is refused without building it", () => {
  const root = newVault();
  const r = importCsv(
    root,
    csvFile("commas.csv", `name,url,username,password\n${",".repeat(5 * 1024 * 1024)}\n`),
  );
  assert.equal(r.code, 7, r.err);
  assert.match(r.err, /isn't a Chrome, Edge or Brave passwords file/);
});

test("junk rows never crash the import", () => {
  const root = newVault();
  const pieces = [
    '"',
    '""',
    ",",
    "\n",
    "\r\n",
    "\r",
    "https://j.example/",
    "x",
    " ",
    "é",
    "\u0000",
    "=cmd",
  ];
  for (let n = 0; n < 5; n++) {
    let body = "name,url,username,password\n";
    for (let i = 0; i < 300; i++) body += pieces[Math.floor(Math.random() * pieces.length)];
    const r = importCsv(root, csvFile(`junk${n}.csv`, body));
    assert.ok(r.code === 0 || r.code === 7, `exit ${r.code}: ${r.err}`);
  }
});
