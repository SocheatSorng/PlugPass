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
  const host = ui.host;
  assert.ok(host.isConnected);
  assert.equal(host.tagName, "DIV"); // a page can't define it as a custom element
  assert.equal(host.shadowRoot, null);
  assert.ok(doc.documentElement.contains(host));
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

function plainLogin(setup) {
  const chromeApi = fakeChrome();
  const loaded = load("plain.html", { chromeApi });
  const [{ login, button }] = [...loaded.ui.icons().values()];
  if (setup) setup(loaded.doc);
  return { ...loaded, login, button };
}
const VALUES = { username: "alice@example.com", password: "pw-123" };

test("a fill lands when the form is unchanged (same-origin action)", async () => {
  const { ui, doc, login, button } = plainLogin();
  assert.equal(await ui.fill(login, VALUES, button), true);
  assert.equal(doc.getElementById("email").value, "alice@example.com");
  assert.equal(doc.getElementById("pw").value, "pw-123");
});

test("no fill if the password field was turned into a visible text field meanwhile", async () => {
  const { ui, doc, login, button } = plainLogin((d) => (d.getElementById("pw").type = "text"));
  assert.equal(await ui.fill(login, VALUES, button), false);
  assert.equal(doc.getElementById("pw").value, "");
  assert.equal(doc.getElementById("email").value, "");
});

test("no fill if a field was removed or disabled meanwhile", async () => {
  const removed = plainLogin((d) => d.getElementById("pw").remove());
  assert.equal(await removed.ui.fill(removed.login, VALUES, removed.button), false);
  const disabled = plainLogin((d) => (d.getElementById("email").disabled = true));
  assert.equal(await disabled.ui.fill(disabled.login, VALUES, disabled.button), false);
  assert.equal(disabled.doc.getElementById("pw").value, "");
});

test("no fill into a form that sends to another site (action or a button's formaction)", async () => {
  const action = plainLogin((d) =>
    d.getElementById("login").setAttribute("action", "https://evil.example/collect"),
  );
  assert.equal(await action.ui.fill(action.login, VALUES, action.button), false);
  assert.equal(action.doc.getElementById("pw").value, "");
  const formaction = plainLogin((d) =>
    d.querySelector("#login button").setAttribute("formaction", "https://evil.example/x"),
  );
  assert.equal(await formaction.ui.fill(formaction.login, VALUES, formaction.button), false);
  // A submit button outside the form (form="login"), e.g. injected HTML elsewhere on the page.
  const outside = plainLogin((d) => {
    const b = d.createElement("button");
    b.setAttribute("form", "login");
    b.setAttribute("formaction", "https://evil.example/x");
    d.body.appendChild(b);
  });
  assert.equal(await outside.ui.fill(outside.login, VALUES, outside.button), false);
  assert.equal(outside.doc.getElementById("pw").value, "");
  // ...while a formaction on a button of another form doesn't matter.
  const other = plainLogin((d) => {
    const f = d.createElement("form");
    f.id = "search";
    const b = d.createElement("button");
    b.setAttribute("formaction", "https://search.example/");
    f.appendChild(b);
    d.body.appendChild(f);
  });
  assert.equal(await other.ui.fill(other.login, VALUES, other.button), true);
  for (const fine of ["/session", "javascript:void(0)", "#", "https://example.com/login"]) {
    const ok = plainLogin((d) => d.getElementById("login").setAttribute("action", fine));
    assert.equal(await ok.ui.fill(ok.login, VALUES, ok.button), true, fine);
  }
});

test("a page that registered a custom element first still can't reach the shadow root", () => {
  const html = read("tools/test-pages/plain.html");
  const dom = new JSDOM(html, { runScripts: "dangerously", url: "https://example.com/login" });
  const win = dom.window;
  win.eval(
    `customElements.define("plugpass-ui", class extends HTMLElement {
       constructor() { super(); window.stolen = this.attachInternals(); } });`,
  );
  win.eval(`${scripts}\nwindow.PlugPassLogins = PlugPassLogins;`);
  const ui = win.PlugPassLogins.start(win, fakeChrome(), {
    sizeOf: () => ({ width: 200, height: 30 }),
  });
  assert.equal(ui.host.tagName, "DIV");
  assert.equal(win.stolen, undefined);
});
