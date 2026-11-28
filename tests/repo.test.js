// Repository hygiene that only shows up in a fresh checkout on Windows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8" });

// Prettier wants LF. With core.autocrlf=true (Git for Windows' default), a file type that
// .gitattributes doesn't pin to LF is checked out with CRLF and fails lint in a fresh checkout (found
// when phase 6 was merged: *.html, *.css and *.mjs weren't pinned).
test("every file type Prettier checks is pinned to LF line endings", () => {
  const files = git("ls-files")
    .split("\n")
    .filter((f) => /\.(js|mjs|cjs|json|html|css|yml|yaml)$/.test(f) && f !== "package-lock.json");
  assert.ok(files.length > 0);
  const attrs = git("check-attr", "eol", "--", ...files);
  const unpinned = attrs
    .split("\n")
    .filter(Boolean)
    .filter((line) => !line.endsWith(": eol: lf"));
  assert.deepEqual(unpinned, []);
});
