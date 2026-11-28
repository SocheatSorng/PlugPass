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
  return detect(read(`tools/test-pages/${page}`));
}

function detect(html, url = "https://example.com/") {
  html = html.includes("</head>")
    ? html.replace("</head>", `<style>${css}</style></head>`)
    : `<style>${css}</style>${html}`;
  const dom = new JSDOM(html, { runScripts: "outside-only", url });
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

// A single email box is only the first step of a login when something says "sign in".
const EMAIL_ONLY = (attrs = "", button = "Continue") =>
  `<form ${attrs}><input id="u" name="email" type="email" /><button>${button}</button></form>`;

test("one email box counts as a login step only with a sign-in sign", () => {
  const step = [{ username: "u", password: null }];
  assert.deepEqual(detect(EMAIL_ONLY()), [], "no sign at all");
  assert.deepEqual(detect(EMAIL_ONLY("", "Sign in")), step, "button says sign in");
  assert.deepEqual(detect(EMAIL_ONLY('action="/login"')), step, "form posts to /login");
  assert.deepEqual(detect(EMAIL_ONLY('name="signIn"')), step, "form named signIn");
  assert.deepEqual(detect(EMAIL_ONLY(), "https://example.com/ap/signin?x=1"), step, "page address");
  assert.deepEqual(
    detect(`<form><input id="u" autocomplete="username" /><button>Next</button></form>`),
    step,
    "autocomplete=username",
  );
  assert.deepEqual(
    detect(`<form><input id="u" name="loginfmt" type="email" /><button>Next</button></form>`),
    step,
    "field named for login",
  );
});

test("sign-up and subscribe boxes are never a login step, even on a sign-in page", () => {
  for (const [attrs, button] of [
    ['action="/signup"', "Continue"],
    ["", "Sign up for GitHub"],
    ["", "Create account"],
    ["", "Subscribe"],
    ['id="newsletter"', "Sign in"],
  ]) {
    assert.deepEqual(detect(EMAIL_ONLY(attrs, button), "https://example.com/login"), [], button);
  }
});

test("a strong sign-in sign wins over a 'Create account' button in the same form", () => {
  const step = [{ username: "u", password: null }];
  // Modelled on Google's identifier page (autocomplete="username webauthn", extra buttons).
  const google = `<form><input id="u" type="email" autocomplete="username webauthn" />
    <button type="button">Create account</button><button type="button">Next</button></form>`;
  assert.deepEqual(detect(google, "https://accounts.example/v3/signin/identifier"), step, "google");
  // Modelled on Microsoft's: the field is named loginfmt; "Create one!" sits in the form.
  const microsoft = `<form name="f1"><input id="u" name="loginfmt" type="email" />
    <button type="button">Create one!</button><input type="submit" value="Next" /></form>`;
  assert.deepEqual(detect(microsoft), step, "microsoft");
  // Modelled on Amazon's: the form posts to /ap/signin; a create-account link-button below.
  const amazon = `<form name="signIn" action="/ap/signin"><input id="u" name="email" type="email" />
    <input type="submit" value="Continue" /><button type="button">Create your account</button></form>`;
  assert.deepEqual(detect(amazon), step, "amazon");
  // A non-submit "Create account" button doesn't rule out "Sign in" on the submit button.
  assert.deepEqual(
    detect(`<form><input id="u" name="email" type="email" />
      <button type="button">Create account</button><button>Sign in</button></form>`),
    step,
  );
});

test("loose words don't count: an /author/ page or a 'joint' form isn't a sign-in sign", () => {
  assert.deepEqual(detect(EMAIL_ONLY(), "https://example.com/author/alice"), []);
  assert.deepEqual(detect(EMAIL_ONLY('id="joint-form"', "Log in")), [
    { username: "u", password: null },
  ]);
});
