// Save after login, page side (extension/src/save.js) in jsdom, on the local test pages: which
// sign-ins are reported, with which fields, and when the "it worked" signal is sent.
// Real (trusted) events can't be made in jsdom, so start() is given a trusted() test that accepts the
// events this file marks as real; page scripts' own events stay untrusted, as in a browser.
import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM, VirtualConsole } from "jsdom";

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");
const scripts = ["extension/src/detect.js", "extension/src/logins.js", "extension/src/save.js"]
  .map(read)
  .join("\n");
const pagesJs = read("tools/test-pages/pages.js");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const open = [];
afterEach(() => open.splice(0).forEach((w) => w.close())); // stops their timers

// Fast timings so the "did it work?" window fits in a test.
const FAST = { watchMs: 1500, goneMs: 300, pollMs: 25, settleMs: [20, 60] };

function load(page, { options = {}, before = "", url = "https://example.com/login" } = {}) {
  const html = read(`tools/test-pages/${page}`).replace(
    '<script src="pages.js"></script>',
    `<script>${pagesJs}</script>`,
  );
  const virtualConsole = new VirtualConsole(); // drops jsdom's "navigation not implemented" notes
  const dom = new JSDOM(html, { runScripts: "dangerously", url, virtualConsole });
  const win = dom.window;
  open.push(win);
  if (before) win.eval(before);
  win.eval(`${scripts}\nwindow.PlugPassSave = PlugPassSave;`);
  const real = new WeakSet();
  const sent = [];
  const listeners = [];
  const chromeApi = {
    runtime: {
      id: "ext",
      sendMessage: async (m) => {
        sent.push(JSON.parse(JSON.stringify(m))); // the browser copies messages too
      },
      onMessage: { addListener: (fn) => listeners.push(fn) },
    },
  };
  const ui = win.PlugPassSave.start(win, chromeApi, {
    sizeOf: () => ({ width: 200, height: 30 }),
    trusted: (e) => real.has(e),
    ...FAST,
    ...options,
  });
  const doc = win.document;
  const $ = (id) => doc.getElementById(id);
  // What a person does: type into a field (as the browser sets it), click, press Enter.
  const type = (id, text) => {
    $(id).value = text;
  };
  const click = (el) => {
    const e = new win.MouseEvent("click", { bubbles: true, cancelable: true });
    real.add(e);
    el.dispatchEvent(e);
  };
  const enter = (el) => {
    const e = new win.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    real.add(e);
    el.dispatchEvent(e);
  };
  const check = () =>
    new Promise((resolve) => {
      const async = listeners[0]({ type: "logins.check" }, { id: "ext" }, (r) =>
        resolve(JSON.parse(JSON.stringify(r))),
      );
      assert.equal(async, true);
    });
  return { win, doc, $, ui, sent, listeners, type, click, enter, check };
}

const attempts = (sent) => sent.filter((m) => m.type === "logins.attempt");
const gone = (sent) => sent.filter((m) => m.type === "logins.gone");

test("single-page login: one attempt with the typed fields, then 'gone' once the form is hidden", async () => {
  const p = load("save-spa.html");
  p.type("user", "alice@example.com");
  p.type("pw", "correct horse");
  p.click(p.doc.querySelector("#login button"));
  assert.deepEqual(attempts(p.sent), [
    { type: "logins.attempt", username: "alice@example.com", password: "correct horse" },
  ]);
  await sleep(800);
  assert.equal(gone(p.sent).length, 1);
  assert.equal(attempts(p.sent).length, 1); // the click and the submit it caused are one attempt
});

test("Enter in the password field is an attempt too (once)", () => {
  const p = load("save-spa.html");
  p.type("user", "bob@example.com");
  p.type("pw", "pw-2");
  p.enter(p.$("pw"));
  p.$("login").requestSubmit(); // the browser's implicit submit after Enter
  assert.deepEqual(attempts(p.sent), [
    { type: "logins.attempt", username: "bob@example.com", password: "pw-2" },
  ]);
});

test("a form that goes to a new page: one attempt (the new page is checked by logins.check)", async () => {
  const p = load("save-post.html");
  p.type("user", "carol");
  p.type("pw", "pw-3");
  p.click(p.doc.querySelector("#login button"));
  assert.deepEqual(attempts(p.sent), [
    { type: "logins.attempt", username: "carol", password: "pw-3" },
  ]);
  const signedIn = load("save-signed-in.html", { url: "https://example.com/save-signed-in.html" });
  assert.deepEqual(await signedIn.check(), { password: false });
  assert.deepEqual(await load("save-post.html").check(), { password: true });
});

test("two-step login: the username page and the password page each report their own field", () => {
  const step1 = load("two-step.html");
  step1.type("ident", "tina@example.com");
  step1.click(step1.doc.querySelector("#step1 button"));
  assert.deepEqual(attempts(step1.sent), [
    { type: "logins.attempt", username: "tina@example.com", password: null },
  ]);
  const step2 = load("two-step-password.html");
  step2.type("pw", "tina-pass");
  step2.click(step2.doc.querySelector("#step2 button"));
  assert.deepEqual(attempts(step2.sent), [
    { type: "logins.attempt", username: null, password: "tina-pass" },
  ]);
});

test("a failing login (form hidden while checking, then back with an error) is never 'gone'", async () => {
  const p = load("save-fail.html", { options: { goneMs: 1000 } });
  p.type("user", "dave");
  p.type("pw", "wrong");
  p.click(p.doc.querySelector("#login button"));
  assert.equal(attempts(p.sent).length, 1);
  await sleep(1800);
  assert.deepEqual(gone(p.sent), []);
  assert.equal(p.ui.watching(), false); // gave up after the watch window
  assert.deepEqual(await p.check(), { password: true });
});

test("a password field still on screen after the watch window means no 'gone'", async () => {
  const p = load("plain.html");
  p.type("email", "erin@example.com");
  p.type("pw", "pw-5");
  p.click(p.doc.querySelector("#login button"));
  assert.equal(attempts(p.sent).length, 1);
  await sleep(1700);
  assert.deepEqual(gone(p.sent), []);
  assert.equal(p.ui.watching(), false);
});

test("a page that fills and 'submits' its own form from script reports nothing", async () => {
  const p = load("save-fake.html");
  await sleep(800);
  assert.deepEqual(p.sent, []);
});

test("sign-up and new-password forms report nothing", () => {
  const p = load("save-signup.html");
  p.type("user", "new@example.com");
  p.type("pw", "pw-6");
  p.type("pw2", "pw-6");
  p.click(p.doc.querySelector("#signup button"));
  p.type("user2", "newbie");
  p.type("pw3", "pw-7");
  p.click(p.doc.querySelector("#newpw button"));
  assert.deepEqual(p.sent, []);
});

test("nothing is read from the fields before an attempt", async () => {
  const count = `
    window.__reads = 0;
    const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    Object.defineProperty(HTMLInputElement.prototype, "value", {
      configurable: true,
      get() { window.__reads++; return d.get.call(this); },
      set(v) { d.set.call(this, v); },
    });`;
  const p = load("save-spa.html", { before: count });
  p.type("user", "frank");
  p.type("pw", "pw-8");
  p.click(p.$("user")); // clicks and keys in the form that aren't a sign-in
  p.enter(p.doc.body);
  p.$("pw").dispatchEvent(new p.win.Event("input", { bubbles: true }));
  await sleep(100);
  assert.equal(p.win.__reads, 0);
  p.click(p.doc.querySelector("#login button"));
  assert.ok(p.win.__reads > 0);
  assert.equal(attempts(p.sent).length, 1);
});

test("no attempt: empty password, oversized field, a form that sends elsewhere, an opaque origin", () => {
  const empty = load("save-spa.html");
  empty.type("user", "gina");
  empty.click(empty.doc.querySelector("#login button"));
  assert.deepEqual(empty.sent, []);

  const big = load("save-spa.html");
  big.type("user", "x".repeat(1025));
  big.type("pw", "pw");
  big.click(big.doc.querySelector("#login button"));
  assert.deepEqual(big.sent, []);

  const elsewhere = load("save-spa.html");
  elsewhere.$("login").setAttribute("action", "https://evil.example/collect");
  elsewhere.type("user", "hank");
  elsewhere.type("pw", "pw");
  elsewhere.click(elsewhere.doc.querySelector("#login button"));
  assert.deepEqual(elsewhere.sent, []);

  const outside = load("save-spa.html");
  const b = outside.doc.createElement("button");
  b.setAttribute("form", "login");
  b.setAttribute("formaction", "https://evil.example/x");
  outside.doc.body.appendChild(b);
  outside.type("user", "hank");
  outside.type("pw", "pw");
  outside.click(outside.doc.querySelector("#login button"));
  assert.deepEqual(outside.sent, [], "a form= button outside the form posts elsewhere");

  const opaque = load("save-spa.html", { url: "about:blank" });
  opaque.type("user", "ivy");
  opaque.type("pw", "pw");
  opaque.click(opaque.doc.querySelector("#login button"));
  assert.deepEqual(opaque.sent, []);
});

test("a script-made submit more than 1 second after the person's last click doesn't count", () => {
  let t = 1000;
  const p = load("save-spa.html", { options: { now: () => t } });
  p.type("user", "jack@example.com");
  p.type("pw", "pw");
  p.click(p.$("user"));
  t += 1500;
  p.$("login").requestSubmit();
  assert.deepEqual(p.sent, []);
  p.click(p.$("pw")); // a real click inside the form, then the page's submit right after: counts
  t += 200;
  p.$("login").requestSubmit();
  assert.equal(attempts(p.sent).length, 1);
});

test("a real click in another form doesn't make this form's script submit count", () => {
  const p = load("plain.html");
  p.type("email", "kim@example.com");
  p.type("pw", "pw");
  p.click(p.doc.querySelector("input[type=search]"));
  p.$("login").requestSubmit();
  assert.deepEqual(p.sent, []);
});

test("logins.check is answered only for PlugPass itself", () => {
  const p = load("plain.html");
  assert.equal(
    p.listeners[0]({ type: "logins.check" }, { id: "other" }, () => assert.fail()),
    false,
  );
});
