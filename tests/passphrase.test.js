// Vault passphrase rules and "Suggest" (phase 7 task 4), through the test build's passphrase-check
// and passphrase-suggest commands. The common-password list and the word list are embedded in the
// exe by build.ps1 from host/data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));
const words = readFileSync(new URL("../host/data/eff-short-words.txt", import.meta.url), "utf8")
  .split("\n")
  .filter(Boolean);
const common = readFileSync(new URL("../host/data/common-passwords.txt", import.meta.url), "utf8")
  .split("\n")
  .filter(Boolean);

function check(...passphrases) {
  assert.ok(existsSync(exe), "build first: .\\build.ps1");
  const r = spawnSync(exe, ["passphrase-check"], {
    input: passphrases.map((p) => `${p}\r\n`).join(""),
    timeout: 60000,
  });
  assert.equal(r.status, 0, r.stderr.toString());
  return r.stdout.toString().trim().split(/\r?\n/);
}

test("the bundled lists are what the README says", () => {
  assert.equal(words.length, 1295);
  assert.equal(new Set(words).size, words.length);
  assert.ok(words.every((w) => /^[a-z]{3,5}$/.test(w)));
  assert.equal(common.length, 10001);
});

test("too short is refused", () => {
  const [a, b, c] = check("", "short words", "x1y2z3w4v5u");
  for (const r of [a, b, c]) assert.match(r, /at least 12 characters/);
  assert.equal(check("twelve chars")[0], "ok");
});

test("repeated characters and repeated pieces are refused", () => {
  const results = check(
    "aaaaaaaaaaaa",
    "abababababab",
    "abcabcabcabc",
    "aaaabbbbcccc",
    "passwordpassword",
  );
  assert.match(results[0], /too few different/);
  assert.match(results[1], /too few different/);
  assert.match(results[2], /too few different|repeated/);
  assert.match(results[3], /too few different/);
  assert.match(results[4], /repeated/);
  assert.match(check("correct horse battery")[0], /^ok$/);
});

test("common passwords are refused, also with spaces, case or a few characters added", () => {
  const long = common.filter((p) => p.length >= 12 && new Set(p).size >= 5 && /^[a-z]+$/.test(p));
  assert.ok(long.length > 0);
  const variants = [
    long[0],
    long[0].toUpperCase(),
    `${long[0]}2024`,
    `!!${long[0]}`,
    "password1234",
    "Password2024!",
    "iloveyou1234",
    "q w e r t y u i o p",
  ];
  const results = check(...variants);
  results.forEach((r, i) => {
    // Some variants are refused by the earlier rules; none may pass.
    assert.notEqual(r, "ok", variants[i]);
  });
  assert.match(check("Password2024!")[0], /most common/);
  assert.match(check(`${long[0]}`)[0], /most common/);
});

test("Suggest: five random words from the list, about 52 bits, accepted by the rules", () => {
  const r = spawnSync(exe, ["passphrase-suggest", "300"], { timeout: 60000 });
  assert.equal(r.status, 0, r.stderr.toString());
  const lines = r.stdout.toString().trim().split(/\r?\n/);
  const [, bits, , count] = lines[0].split(" ");
  assert.equal(Number(count), words.length);
  assert.ok(Number(bits) > 51 && Number(bits) < 52, bits);
  const suggestions = lines.slice(1);
  assert.equal(suggestions.length, 300);
  const set = new Set(words);
  const seen = new Map();
  for (const s of suggestions) {
    const parts = s.split("-");
    assert.equal(parts.length, 5, s);
    for (const p of parts) {
      assert.ok(set.has(p), `${p} not in the list`);
      seen.set(p, (seen.get(p) ?? 0) + 1);
    }
  }
  assert.equal(new Set(suggestions).size, suggestions.length, "a repeated suggestion");
  // 1500 draws from 1295 words: a fair generator uses most of the list and repeats no word often.
  assert.ok(seen.size > 750, `only ${seen.size} different words`);
  assert.ok(Math.max(...seen.values()) < 10, "one word far too often");
  assert.ok(check(...suggestions.slice(0, 50)).every((x) => x === "ok"));
});

test("the real build has no passphrase test commands", () => {
  for (const args of [["passphrase-check"], ["passphrase-suggest", "1"]]) {
    const r = spawnSync(realExe, args, { input: "x\r\n", timeout: 60000 });
    assert.equal(r.status, 2, args[0]);
  }
});
