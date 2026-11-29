// The service worker's login broker (extension/src/logins-bg.js) with a fake helper app and fake
// tabs: where the origin comes from, who may use an account list, and what each page gets.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  createLoginBroker,
  isValidAccountsReply,
  isValidFillReply,
  siteName,
  TOKEN_MS,
  TWO_STEP_MS,
  ATTEMPT_MS,
} from "../extension/src/logins-bg.js";

const EXT = "amppkfbnjicgeeakigkmafdllhknaigl";
const SITE = "https://example.com";
const LOGINS = {
  [SITE]: [
    { id: "a1", username: "alice", password: "alice-pw" },
    { id: "b2", username: "bob", password: "bob-pw" },
  ],
  "https://solo.example": [{ id: "s1", username: "sam", password: "sam-pw" }],
};

function setup({ top = SITE, check = { password: false } } = {}) {
  let clock = 1000;
  let n = 0;
  const asked = [];
  const sent = [];
  const checks = [];
  const timers = [];
  const broker = createLoginBroker({
    extensionId: EXT,
    askHost: async (req) => {
      asked.push(req);
      const logins = Object.hasOwn(LOGINS, req.origin) ? LOGINS[req.origin] : [];
      if (req.type === "logins.list") {
        return { status: "ok", accounts: logins.map(({ id, username }) => ({ id, username })) };
      }
      const l = logins.find((x) => x.id === req.login);
      return l
        ? { status: "ok", username: l.username, password: l.password }
        : { status: "error", name: "NotFoundError", message: "No saved login for this site." };
    },
    sendToFrame: (tabId, { frameId, documentId }, message) =>
      sent.push(documentId ? { tabId, frameId, documentId, message } : { tabId, frameId, message }),
    askTopOrigin: async () => top,
    checkFrame: async (tabId, frameId) => {
      checks.push({ tabId, frameId });
      return typeof check === "function" ? check() : check;
    },
    setTimer: (fn, ms) => timers.push({ fn, ms }),
    now: () => clock,
    newToken: () => `token-${++n}`,
  });
  const tick = (ms) => (clock += ms);
  return { broker, asked, sent, tick, checks, timers };
}

const page = (origin = SITE, { tab = 7, frame = 0 } = {}) => ({
  id: EXT,
  tab: { id: tab },
  frameId: frame,
  origin,
  url: `${origin}/login`,
});
const picker = (tab = 7) => ({
  id: EXT,
  tab: { id: tab },
  url: `chrome-extension://${EXT}/picker.html`,
  origin: `chrome-extension://${EXT}`,
});
const open = (need = "both") => ({ type: "logins.open", need });

test("the site is the sender's origin, never one named in the message", async () => {
  const { broker, asked } = setup();
  await broker.handleContent({ ...open(), origin: "https://solo.example" }, page());
  assert.deepEqual(asked[0], { type: "logins.list", origin: SITE });
});

test("one saved account fills at once; none says so", async () => {
  const { broker } = setup();
  assert.deepEqual(await broker.handleContent(open(), page("https://solo.example")), {
    action: "fill",
    username: "sam",
    password: "sam-pw",
  });
  assert.deepEqual(await broker.handleContent(open(), page("https://nothing.example")), {
    action: "none",
  });
});

test("one account inside another site's frame shows the list first, naming the outer site", async () => {
  const framed = setup({ top: "https://shop.example" });
  const r = await framed.broker.handleContent(open(), page("https://solo.example", { frame: 2 }));
  assert.deepEqual(r, { action: "pick", token: "token-1", count: 1 });
  const shown = await framed.broker.handlePicker(
    { type: "picker.accounts", token: "token-1" },
    picker(),
  );
  assert.equal(shown.inside, "shop.example");
  // The top frame can't be told: the list too (never a silent fill).
  const unknown = setup({ top: null });
  const u = await unknown.broker.handleContent(open(), page("https://solo.example", { frame: 2 }));
  assert.equal(u.action, "pick");
  // Its own site's frame, or the top frame: fills at once as before.
  const own = setup({ top: "https://solo.example" });
  const o = await own.broker.handleContent(open(), page("https://solo.example", { frame: 2 }));
  assert.equal(o.action, "fill");
});

test("several accounts: a token; the picker sees usernames only, then the choice fills that frame", async () => {
  const { broker, sent } = setup();
  const r = await broker.handleContent(open(), page(SITE, { frame: 3 }));
  assert.deepEqual(r, { action: "pick", token: "token-1", count: 2 });
  const shown = await broker.handlePicker({ type: "picker.accounts", token: "token-1" }, picker());
  assert.deepEqual(shown.accounts, [
    { id: "a1", username: "alice" },
    { id: "b2", username: "bob" },
  ]);
  assert.ok(!JSON.stringify(shown).includes("-pw"));
  const chosen = await broker.handlePicker(
    { type: "picker.choose", token: "token-1", login: "b2" },
    picker(),
  );
  assert.equal(chosen.ok, true);
  assert.deepEqual(sent, [
    {
      tabId: 7,
      frameId: 3,
      message: { type: "logins.fill", token: "token-1", username: "bob", password: "bob-pw" },
    },
  ]);
});

test("a token works once, only in its own tab, only from the picker page, and expires", async () => {
  const { broker, tick } = setup();
  await broker.handleContent(open(), page());
  const ask = (token, sender) => broker.handlePicker({ type: "picker.accounts", token }, sender);
  assert.equal((await ask("token-1", picker(8))).ok, false); // another tab
  assert.equal(
    (await ask("token-1", { ...picker(), url: "https://example.com/picker.html" })).ok,
    false,
  );
  assert.equal((await ask("token-1", page())).ok, false); // a content script isn't the picker
  assert.equal((await ask("token-1", { ...picker(), id: "someone-else" })).ok, false);
  assert.equal((await ask("nope", picker())).ok, false);
  assert.equal((await ask("token-1", picker())).ok, true);
  const choose = (login) =>
    broker.handlePicker({ type: "picker.choose", token: "token-1", login }, picker());
  assert.equal((await choose("s1")).ok, false); // not one of this origin's accounts
  assert.equal((await choose("a1")).ok, true);
  assert.equal((await choose("a1")).ok, false); // used up

  await broker.handleContent(open(), page());
  tick(TOKEN_MS + 1);
  assert.equal((await ask("token-2", picker())).ok, false);
});

test("messages from pages, other extensions or with a fake origin are refused", async () => {
  const { broker, asked } = setup();
  for (const sender of [
    { ...page(), id: "evil" },
    { ...page(), tab: undefined },
    { ...page(), origin: undefined },
    { ...page(), origin: `chrome-extension://${EXT}` },
    { ...page(), frameId: undefined },
  ]) {
    assert.equal((await broker.handleContent(open(), sender)).action, "error");
  }
  assert.equal((await broker.handleContent({ type: "logins.fill" }, page())).action, "error");
  assert.equal(asked.length, 0);
});

test("a page gets only the fields it has: username-only or password-only", async () => {
  const { broker } = setup();
  assert.deepEqual(await broker.handleContent(open("username"), page("https://solo.example")), {
    action: "fill",
    username: "sam",
    password: undefined,
  });
  const { broker: b2 } = setup();
  assert.deepEqual(await b2.handleContent(open("password"), page("https://solo.example")), {
    action: "fill",
    username: undefined,
    password: "sam-pw",
  });
});

test("two-step login: the password page fills the account picked on the username page", async () => {
  const { broker, asked } = setup();
  await broker.handleContent(open("username"), page());
  await broker.handlePicker({ type: "picker.choose", token: "token-1", login: "b2" }, picker());
  asked.length = 0;
  const r = await broker.handleContent(open("password"), page());
  assert.deepEqual(r, { action: "fill", username: undefined, password: "bob-pw" });
  assert.deepEqual(
    asked.map((a) => a.type),
    ["logins.fill"],
  );
});

test("two-step memory: same tab and origin only, 5 minutes, used once", async () => {
  const { broker, tick } = setup();
  await broker.handleContent(open("username"), page("https://solo.example"));
  // Another origin in the same tab doesn't get it.
  assert.equal((await broker.handleContent(open("password"), page())).action, "pick");

  await broker.handleContent(open("username"), page("https://solo.example"));
  tick(TWO_STEP_MS + 1);
  const late = await broker.handleContent(open("password"), page());
  assert.equal(late.action, "pick");

  await broker.handleContent(open("username"), page());
  await broker.handlePicker({ type: "picker.choose", token: "token-3", login: "a1" }, picker());
  assert.equal(
    (await broker.handleContent(open("password"), page(SITE, { tab: 9 }))).action,
    "pick",
  );
});

test("the list says when the login frame's site isn't the address bar's", async () => {
  const { broker } = setup({ top: "https://shop.example" });
  await broker.handleContent(open(), page(SITE, { frame: 2 }));
  const shown = await broker.handlePicker({ type: "picker.accounts", token: "token-1" }, picker());
  assert.equal(shown.site, "example.com");
  assert.equal(shown.inside, "shop.example");

  const { broker: unknownTop } = setup({ top: null });
  await unknownTop.handleContent(open(), page(SITE, { frame: 2 }));
  const s2 = await unknownTop.handlePicker({ type: "picker.accounts", token: "token-1" }, picker());
  assert.equal(s2.inside, "another site");

  const { broker: same } = setup();
  await same.handleContent(open(), page());
  const s3 = await same.handlePicker({ type: "picker.accounts", token: "token-1" }, picker());
  assert.equal(s3.inside, null);
});

test("helper errors become a short message; replies of the wrong shape are rejected", async () => {
  const { broker } = setup();
  const failing = createLoginBroker({
    extensionId: EXT,
    askHost: async () => ({ status: "error", name: "NotAllowedError", message: "No drive." }),
    sendToFrame: () => {},
    askTopOrigin: async () => null,
  });
  assert.deepEqual(await failing.handleContent(open(), page()), {
    action: "error",
    message: "No drive.",
  });
  assert.ok(broker);
  assert.equal(
    isValidAccountsReply({ status: "ok", accounts: [{ id: "a", username: "" }] }),
    false,
  );
  assert.equal(isValidAccountsReply({ status: "ok", accounts: [{ id: 1, username: "u" }] }), false);
  assert.equal(isValidFillReply({ status: "ok", username: "u" }), false);
  assert.equal(siteName("https://example.com:8443"), "example.com:8443");
  assert.equal(siteName("not a url"), null);
});

test("closing the list tells the frame; a closed tab forgets its tokens", async () => {
  const { broker, sent } = setup();
  await broker.handleContent(open(), page(SITE, { frame: 4 }));
  await broker.handlePicker({ type: "picker.close", token: "token-1" }, picker());
  assert.deepEqual(sent, [
    { tabId: 7, frameId: 4, message: { type: "logins.close", token: "token-1" } },
  ]);
  await broker.handleContent(open(), page());
  broker.forgetTab(7);
  const r = await broker.handlePicker({ type: "picker.accounts", token: "token-2" }, picker());
  assert.equal(r.ok, false);
});

test("the fill goes to the exact document that asked (a navigated frame gets nothing)", async () => {
  const { broker, sent } = setup();
  await broker.handleContent(open(), { ...page(SITE, { frame: 5 }), documentId: "doc-1" });
  await broker.handlePicker({ type: "picker.choose", token: "token-1", login: "a1" }, picker());
  assert.equal(sent[0].documentId, "doc-1");
  assert.equal(sent[0].frameId, 5);
  const bad = await broker.handleContent(open(), { ...page(), documentId: 42 });
  assert.equal(bad.action, "error");
});

// ---- Save after login ----

const attempt = (username, password) => ({ type: "logins.attempt", username, password });
const doc = (origin = SITE, opts = {}, documentId = "doc-1") => ({
  ...page(origin, opts),
  documentId,
});
const saves = (asked) => asked.filter((r) => r.type === "logins.save");
const settle = () => new Promise((r) => setImmediate(r));

test("save: an attempt is offered after the page shows it worked, with the sender's origin", async () => {
  const { broker, asked, checks } = setup();
  await broker.handleContent(
    { ...attempt("alice", "new-pw"), origin: "https://evil.example" },
    doc(),
  );
  assert.deepEqual(saves(asked), []); // nothing until the sign-in seems to have worked
  await broker.pageLoaded(7);
  assert.deepEqual(checks, [{ tabId: 7, frameId: 0 }]);
  assert.deepEqual(saves(asked), [
    { type: "logins.save", origin: SITE, username: "alice", password: "new-pw", inside: null },
  ]);
  await broker.pageLoaded(7);
  assert.equal(saves(asked).length, 1); // offered once
});

test("save: a password field still on screen, or no answer, means no offer; it expires", async () => {
  let answer = { password: true };
  const { broker, asked, tick } = setup({ check: () => answer });
  await broker.handleContent(attempt("bob", "typo"), doc());
  await broker.pageLoaded(7);
  answer = null;
  await broker.pageLoaded(7);
  assert.deepEqual(saves(asked), []);
  answer = { password: false };
  tick(ATTEMPT_MS + 1);
  await broker.pageLoaded(7);
  assert.deepEqual(saves(asked), []);
  assert.deepEqual(broker.pendingTabs(), []);
});

test("save: 'gone' counts only from the attempt's own tab, frame, document and origin", async () => {
  const { broker, asked } = setup();
  await broker.handleContent(attempt("carol", "pw"), doc(SITE, { frame: 3 }));
  await broker.handleContent({ type: "logins.gone" }, doc(SITE, { tab: 8, frame: 3 }));
  await broker.handleContent({ type: "logins.gone" }, doc(SITE, { frame: 0 }));
  await broker.handleContent({ type: "logins.gone" }, doc(SITE, { frame: 3 }, "doc-2"));
  await broker.handleContent({ type: "logins.gone" }, doc("https://solo.example", { frame: 3 }));
  await settle();
  assert.deepEqual(saves(asked), []);
  await broker.handleContent({ type: "logins.gone" }, doc(SITE, { frame: 3 }));
  await settle();
  assert.equal(saves(asked).length, 1);
  assert.equal(saves(asked)[0].inside, null); // the test's top frame is the same site
});

test("save: a login in another site's frame says so; another tab's page load offers nothing", async () => {
  const { broker, asked, checks } = setup({ top: "https://news.example" });
  await broker.handleContent(attempt("dave", "pw"), doc(SITE, { frame: 2 }));
  await broker.pageLoaded(9);
  assert.deepEqual(checks, []);
  await broker.pageLoaded(7);
  assert.deepEqual(checks, [{ tabId: 7, frameId: 2 }]);
  assert.equal(saves(asked)[0].inside, "news.example");
});

test("save: a new attempt replaces the last; a closed tab and the 30-second timer drop it", async () => {
  const { broker, asked, timers } = setup();
  await broker.handleContent(attempt("erin", "first"), doc());
  await broker.handleContent(attempt("erin", "second"), doc());
  await broker.pageLoaded(7);
  assert.deepEqual(
    saves(asked).map((r) => r.password),
    ["second"],
  );
  await broker.handleContent(attempt("erin", "third"), doc());
  broker.forgetTab(7);
  await broker.pageLoaded(7);
  assert.equal(saves(asked).length, 1);
  await broker.handleContent(attempt("erin", "fourth"), doc());
  assert.deepEqual(broker.pendingTabs(), [7]);
  const last = timers[timers.length - 1];
  assert.ok(last.ms > ATTEMPT_MS);
  last.fn();
  assert.deepEqual(broker.pendingTabs(), []);
});

test("save: http pages, bad fields and messages not from our content script are refused", async () => {
  const { broker, asked } = setup();
  const cases = [
    [attempt("x", "pw"), doc("http://example.com")],
    [attempt("x", ""), doc()],
    [attempt("x", "p".repeat(1025)), doc()],
    [attempt(42, "pw"), doc()],
    [attempt(null, null), doc()],
    [attempt("x", "pw"), { ...doc(), id: "other-extension" }],
    [attempt("x", "pw"), { ...doc(), origin: `chrome-extension://${EXT}` }],
  ];
  for (const [msg, sender] of cases) {
    await broker.handleContent(msg, sender);
  }
  assert.deepEqual(broker.pendingTabs(), []);
  await broker.pageLoaded(7);
  assert.deepEqual(saves(asked), []);
});

test("save: two-step login: the username page's username goes with the password page's password", async () => {
  const { broker, asked, tick } = setup();
  await broker.handleContent(attempt("tina@example.com", null), doc(SITE, {}, "step-1"));
  tick(60 * 1000);
  await broker.handleContent(attempt(null, "tina-pass"), doc(SITE, {}, "step-2"));
  await broker.pageLoaded(7);
  assert.equal(saves(asked)[0].username, "tina@example.com");
  // Another origin, or after 5 minutes: no username is borrowed.
  await broker.handleContent(attempt("tom@example.com", null), doc());
  await broker.handleContent(attempt(null, "x"), doc("https://solo.example"));
  await broker.pageLoaded(7);
  assert.equal(saves(asked)[1].username, null);
  await broker.handleContent(attempt("tom@example.com", null), doc());
  tick(TWO_STEP_MS + 1);
  await broker.handleContent(attempt(null, "y"), doc());
  await broker.pageLoaded(7);
  assert.equal(saves(asked)[2].username, null);
});

test("save: at most one save request open at a time", async () => {
  let release;
  const asked = [];
  const broker = createLoginBroker({
    extensionId: EXT,
    askHost: (req) => {
      asked.push(req);
      return new Promise((r) => (release = r));
    },
    sendToFrame: () => {},
    askTopOrigin: async () => SITE,
    checkFrame: async () => ({ password: false }),
    setTimer: () => {},
  });
  await broker.handleContent(attempt("a", "1"), doc(SITE, { tab: 1 }));
  await broker.handleContent(attempt("b", "2"), doc(SITE, { tab: 2 }));
  const first = broker.pageLoaded(1);
  await settle();
  await broker.pageLoaded(2);
  assert.equal(asked.length, 1);
  release({ status: "ok" });
  await first;
  await broker.handleContent(attempt("c", "3"), doc(SITE, { tab: 3 }));
  const third = broker.pageLoaded(3);
  await settle();
  assert.equal(asked.length, 2);
  release({ status: "ok" });
  await third;
});

test("save: the service worker never puts logins in chrome.storage", () => {
  for (const file of ["logins-bg.js", "background.js"]) {
    const src = readFileSync(new URL(`../extension/src/${file}`, import.meta.url), "utf8");
    assert.doesNotMatch(src, /chrome\.storage|localStorage|indexedDB/, file);
  }
});

test("save: another site's frame in the same tab can't cancel a pending sign-in", async () => {
  const { broker, asked } = setup();
  await broker.handleContent(attempt("gina", "real-pw"), doc());
  await broker.handleContent(attempt("ad", "ad-pw"), doc("https://ads.example", { frame: 4 }));
  await broker.pageLoaded(7);
  assert.deepEqual(
    saves(asked).map((r) => [r.origin, r.username]),
    [[SITE, "gina"]],
  );
});
