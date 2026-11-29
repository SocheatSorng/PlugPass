// Repository hygiene that only shows up in a fresh checkout on Windows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { join } from "node:path";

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

// Found on the first push of phase 10: the sign-in tile is built before the helper app, and on a
// fresh checkout (CI) bin\ didn't exist yet, so the linker couldn't write the DLL.
test("build.ps1 creates each output folder before the tile build writes into it", () => {
  const build = readFileSync(join(root, "build.ps1"), "utf8");
  const loop = build.slice(
    build.indexOf("foreach ($v in"),
    build.indexOf('Write-Host "Built $dll"'),
  );
  const mkdir = loop.indexOf("New-Item -ItemType Directory -Force (Join-Path $root $v.Out)");
  assert.ok(mkdir >= 0, "the tile loop creates bin\ and bin\test\\");
  assert.ok(mkdir < loop.indexOf("cmd /c"), "...before the compiler runs");
});
