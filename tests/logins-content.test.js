// The logins content script (extension/src/logins.js) in jsdom with a fake chrome API: how it fills,
// what it refuses, and the frame visibility check. Real clicks (isTrusted) can't be made in jsdom;
// the click-to-fill path is checked in a browser on the local test pages.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");
const scripts = ["extension/src/detect.js", "extension/src/logins.js"].map(read).join("\n");
const pagesJs = read("tools/test-pages/pages.js");

// Loads a test page with its own scripts running (pages.js inlined), then the content scripts.
function load(page, { chromeApi = null } = {}) {
  const html = read(`tools/test-pages/${page}`).replace(
    '<script src="pages.js"></script>',
    `<script>${pagesJs}</script>`,
  );
  const dom = new JSDOM(html, { runScripts: "dangerously", url: "https://example.com/login" });
  const win = dom.window;
  win.eval(`${scripts}\nwindow.PlugPassLogins = PlugPassLogins;`);
  const sizeOf = () => ({ width: 200, height: 30 });
  const ui = chromeApi ? win.PlugPassLogins.start(win, chromeApi, { sizeOf }) : null;
  return { win, doc: win.document, ui };
}

function fakeChrome() {
  const listeners = [];
  const sent = [];
  return {
    sent,
    listeners,
    runtime: {
      id: "ext",
      getURL: (p) => `chrome-extension://ext/${p}`,
      sendMessage: async (m) => {
        sent.push(m);
        return { action: "none" };
      },
      onMessage: { addListener: (fn) => listeners.push(fn) },
    },
  };
}

test("fill uses the native value setter, so framework-style pages see the change", () => {
  const { win, doc } = load("framework.html");
  win.PlugPassLogins.fillField(doc.getElementById("user"), "alice");
  win.PlugPassLogins.fillField(doc.getElementById("pw"), "s3cret!");
  assert.equal(
    doc.getElementById("state").textContent,
    'state: username="alice" password length=7',
  );
});

test("the framework page really ignores a plain value assignment (so the test above means something)", () => {
  const { win, doc } = load("framework.html");
  const el = doc.getElementById("user");
  el.value = "mallory";
  el.dispatchEvent(new win.Event("input", { bubbles: true }));
  assert.equal(doc.getElementById("state").textContent, 'state: username="" password length=0');
});

test("an icon per login form, kept out of the page's reach (closed shadow root)", () => {
  const chromeApi = fakeChrome();
  const { doc, ui } = load("decoys.html", { chromeApi });
  // decoys.html has one real login; the decoys are hidden by CSS jsdom understands only partly, so
  // count icons on the visible "real" form only.
  const fields = [...ui.icons().keys()].map((f) => f.closest("form").id);
  assert.ok(fields.includes("real"));
  const host = doc.querySelector("plugpass-ui");
  assert.ok(host);
  assert.equal(host.shadowRoot, null);
});

test("a click a page script makes (not a real click) asks for nothing", async () => {
  const chromeApi = fakeChrome();
  const { win, ui } = load("plain.html", { chromeApi });
  const [{ button }] = [...ui.icons().values()];
  button.dispatchEvent(new win.MouseEvent("click", { bubbles: true }));
  button.click();
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(chromeApi.sent, []);
});

test("fills from the service worker only for the open list's token; whoami only in the top frame", () => {
  const chromeApi = fakeChrome();
  const { doc } = load("plain.html", { chromeApi });
  const [listener] = chromeApi.listeners;
  const me = { id: "ext" };
  listener({ type: "logins.fill", token: "guess", username: "x", password: "y" }, me, () => {});
  assert.equal(doc.getElementById("email").value, "");
  listener({ type: "logins.fill", token: "t", username: "x" }, { id: "other" }, () => {});
  assert.equal(doc.getElementById("email").value, "");
  let origin = null;
  listener({ type: "logins.whoami" }, me, (o) => (origin = o));
  assert.equal(origin, "https://example.com");
});

test("in a frame, the login box must be visible on screen (IntersectionObserver v2)", async () => {
  const { win } = load("plain.html");
  const frameWin = (isVisible, hasIO = true) => {
    const fake = {
      top: {},
      setTimeout: (fn, ms) => setTimeout(fn, ms),
      IntersectionObserver: hasIO
        ? class {
            constructor(cb, opts) {
              assert.equal(opts.trackVisibility, true);
              this.cb = cb;
            }
            observe() {
              setTimeout(() => this.cb([{ isVisible }]), 5);
            }
            disconnect() {}
          }
        : undefined,
    };
    return fake;
  };
  const { onScreen } = win.PlugPassLogins;
  assert.equal(await onScreen(frameWin(true), {}), true);
  assert.equal(await onScreen(frameWin(false), {}), false);
  assert.equal(await onScreen(frameWin(undefined), {}), false); // browser can't tell
  assert.equal(await onScreen(frameWin(true, false), {}), false); // no IntersectionObserver
  const top = { top: null };
  top.top = top;
  assert.equal(await onScreen(top, {}), true); // the top frame isn't checked
});
