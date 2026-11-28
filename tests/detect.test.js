// Login-field detection (extension/src/detect.js) on the local test pages in tools/test-pages,
// loaded in jsdom. jsdom has no layout, so field size comes from the CSS width/height (none = normal).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");
const detectSource = read("extension/src/detect.js");
const css = read("tools/test-pages/pages.css");

function load(page) {
  const html = read(`tools/test-pages/${page}`).replace("</head>", `<style>${css}</style></head>`);
  const dom = new JSDOM(html, { runScripts: "outside-only" });
  dom.window.eval(`${detectSource}\nwindow.PlugPassDetect = PlugPassDetect;`);
  const win = dom.window;
  const sizeOf = (el) => {
    const s = win.getComputedStyle(el);
    const px = (v) => (v && v.endsWith("px") ? parseFloat(v) : 100);
    return { width: px(s.width), height: px(s.height) };
  };
  const found = Array.from(win.PlugPassDetect.findLogins(win.document, sizeOf));
  return found.map((l) => ({
    username: l.username ? l.username.id || l.username.name : null,
    password: l.password ? l.password.id || l.password.name : null,
  }));
}

test("plain form: email + password; the search box is ignored", () => {
  assert.deepEqual(load("plain.html"), [{ username: "email", password: "pw" }]);
});

test("framework-style page with no <form>", () => {
  assert.deepEqual(load("framework.html"), [{ username: "user", password: "pw" }]);
});

test("two-step login: username-only page, then password-only page", () => {
  assert.deepEqual(load("two-step.html"), [{ username: "ident", password: null }]);
  assert.deepEqual(load("two-step-password.html"), [{ username: null, password: "pw" }]);
});

test("hidden, invisible, transparent, tiny and [hidden] decoys are never picked", () => {
  assert.deepEqual(load("decoys.html"), [{ username: "user", password: "pw" }]);
});

test("search, sign-up, change-password, disabled and other forms are not logins", () => {
  assert.deepEqual(load("not-login.html"), []);
});
