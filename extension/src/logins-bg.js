// Saved logins, service-worker side: between the content script in a page's frame, the account list
// (picker.html, an extension page) and the helper app.
//
// Trust rules:
// - The site is always sender.origin (the frame's own origin, from the browser), never anything a
//   page or a message says.
// - The account list gets a one-time token bound to the tab, frame and origin that opened it. Only
//   PlugPass's own picker page in that tab can use it, and only for accounts of that origin.
// - The page gets only what its fields need: username-only pages get the username, password-only pages
//   the password.
// - Two-step logins: the account picked on the username page is remembered (by id, never the
//   password) for that tab and origin for 5 minutes, so the password page fills the same account.
// - Save after login: a sign-in attempt (username, password) is kept in memory only, never in the
//   browser's storage, for that tab, frame, document and origin, for 30 seconds, and offered only when
//   that frame then shows no password field. A two-step login's username page is remembered
//   (username only) for 5 minutes. At most one save request is open at a time. Logins the person
//   declined are remembered by the helper (in memory, until it locks or the browser closes).

export const TOKEN_MS = 2 * 60 * 1000;
export const TWO_STEP_MS = 5 * 60 * 1000;
export const ATTEMPT_MS = 30 * 1000;
const NEEDS = new Set(["both", "username", "password"]);
const ERROR_MESSAGE = "PlugPass couldn't get your saved logins.";

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isShortString = (v) => typeof v === "string" && v.length > 0 && v.length <= 1024;

export function isValidAccountsReply(r) {
  return (
    isPlainObject(r) &&
    r.status === "ok" &&
    Array.isArray(r.accounts) &&
    r.accounts.length <= 500 &&
    r.accounts.every((a) => isPlainObject(a) && isShortString(a.id) && isShortString(a.username))
  );
}

export function isValidFillReply(r) {
  return (
    isPlainObject(r) && r.status === "ok" && isShortString(r.username) && isShortString(r.password)
  );
}

// "https://github.com" -> "github.com"; null for anything else.
export function siteName(origin) {
  try {
    return new URL(origin).host || null;
  } catch {
    return null;
  }
}

function fieldsFor(need, login) {
  return {
    username: need === "password" ? undefined : login.username,
    password: need === "username" ? undefined : login.password,
  };
}

export function createLoginBroker({
  extensionId,
  askHost, // (request) => Promise<reply>   request = { type, origin, login? }
  sendToFrame, // (tabId, { frameId, documentId }, message) => void
  askTopOrigin, // (tabId) => Promise<string | null>  the tab's top frame origin, from our content script
  checkFrame = async () => null, // (tabId, frameId) => Promise<{ password: boolean } | null>
  now = Date.now,
  setTimer = (fn, ms) => setTimeout(fn, ms),
  newToken = () => crypto.randomUUID(),
}) {
  const tokens = new Map(); // token -> { tabId, frameId, origin, need, accounts, expires }
  const twoStep = new Map(); // tabId -> { origin, login, expires }
  const attempts = new Map(); // tabId -> { frameId, documentId, origin, username, password, expires }
  const saveTwoStep = new Map(); // tabId -> { origin, username, expires }
  let saving = false;

  function fromContentScript(sender) {
    return (
      isPlainObject(sender) &&
      sender.id === extensionId &&
      isPlainObject(sender.tab) &&
      Number.isInteger(sender.tab.id) &&
      Number.isInteger(sender.frameId) &&
      typeof sender.origin === "string" &&
      (sender.documentId === undefined || typeof sender.documentId === "string") &&
      !sender.origin.startsWith("chrome-extension:")
    );
  }

  function fromPicker(sender) {
    if (!isPlainObject(sender) || sender.id !== extensionId || typeof sender.url !== "string") {
      return false;
    }
    try {
      const u = new URL(sender.url);
      return u.protocol === "chrome-extension:" && u.pathname === "/picker.html";
    } catch {
      return false;
    }
  }

  function target(t) {
    return { frameId: t.frameId, documentId: t.documentId };
  }

  function liveToken(token, tabId) {
    const t = typeof token === "string" ? tokens.get(token) : undefined;
    if (!t || t.tabId !== tabId) {
      return null;
    }
    if (t.expires < now()) {
      tokens.delete(token);
      return null;
    }
    return t;
  }

  async function fill(origin, login, need, tabId) {
    const reply = await askHost({ type: "logins.fill", origin, login });
    if (!isValidFillReply(reply)) {
      return null;
    }
    if (need === "username") {
      twoStep.set(tabId, { origin, login, expires: now() + TWO_STEP_MS });
    } else {
      twoStep.delete(tabId);
    }
    return fieldsFor(need, reply);
  }

  // Content script: the PlugPass icon was clicked (a trusted click on a visible field).
  async function handleContent(msg, sender) {
    if (fromContentScript(sender) && isPlainObject(msg) && msg.type === "logins.attempt") {
      return handleAttempt(msg, sender);
    }
    if (fromContentScript(sender) && isPlainObject(msg) && msg.type === "logins.gone") {
      return handleGone(sender);
    }
    if (!fromContentScript(sender) || !isPlainObject(msg) || msg.type !== "logins.open") {
      return { action: "error", message: "Unsupported request." };
    }
    const need = NEEDS.has(msg.need) ? msg.need : "both";
    const origin = sender.origin;
    const tabId = sender.tab.id;

    const remembered = twoStep.get(tabId);
    if (need === "password" && remembered) {
      twoStep.delete(tabId);
      if (remembered.origin === origin && remembered.expires >= now()) {
        const fields = await fill(origin, remembered.login, need, tabId);
        if (fields) {
          return { action: "fill", ...fields };
        }
      }
    }

    const list = await askHost({ type: "logins.list", origin });
    if (!isValidAccountsReply(list)) {
      const message =
        isPlainObject(list) && typeof list.message === "string" ? list.message : ERROR_MESSAGE;
      return { action: "error", message: message.slice(0, 200) };
    }
    if (list.accounts.length === 0) {
      return { action: "none" };
    }
    // One account fills at once, except inside another site's frame (or when the top site can't
    // be told): then the list shows first and names the outer site (docs/spec.md, Frames).
    const ownTop = sender.frameId === 0 || (await askTopOrigin(tabId)) === origin;
    if (list.accounts.length === 1 && ownTop) {
      const fields = await fill(origin, list.accounts[0].id, need, tabId);
      return fields ? { action: "fill", ...fields } : { action: "error", message: ERROR_MESSAGE };
    }
    const token = newToken();
    tokens.set(token, {
      tabId,
      frameId: sender.frameId,
      documentId: sender.documentId, // the exact document: a navigated frame gets nothing
      origin,
      need,
      accounts: list.accounts.map((a) => ({ id: a.id, username: a.username })),
      expires: now() + TOKEN_MS,
    });
    return { action: "pick", token, count: list.accounts.length };
  }

  // The account list page (picker.html), running in an iframe in the same tab.
  async function handlePicker(msg, sender) {
    if (!fromPicker(sender) || !isPlainObject(msg) || !isPlainObject(sender.tab)) {
      return { ok: false };
    }
    const t = liveToken(msg.token, sender.tab.id);
    if (!t) {
      return { ok: false };
    }
    if (msg.type === "picker.accounts") {
      const top = t.frameId === 0 ? t.origin : await askTopOrigin(t.tabId);
      return {
        ok: true,
        site: siteName(t.origin),
        inside: top === t.origin ? null : (siteName(top) ?? "another site"),
        accounts: t.accounts.map((a) => ({ id: a.id, username: a.username })),
      };
    }
    if (msg.type === "picker.close") {
      tokens.delete(msg.token);
      sendToFrame(t.tabId, target(t), { type: "logins.close", token: msg.token });
      return { ok: true };
    }
    if (msg.type === "picker.choose" && t.accounts.some((a) => a.id === msg.login)) {
      tokens.delete(msg.token); // one use
      const fields = await fill(t.origin, msg.login, t.need, t.tabId);
      sendToFrame(
        t.tabId,
        target(t),
        fields
          ? { type: "logins.fill", token: msg.token, ...fields }
          : { type: "logins.close", token: msg.token, message: ERROR_MESSAGE },
      );
      return { ok: Boolean(fields) };
    }
    return { ok: false };
  }

  // ---- Save after login (phase 8) ----
  // A sign-in attempt waits here (memory only) until the page shows it worked, then becomes one
  // logins.save request to the helper, which asks the person in its own window.

  function dropAttempt(tabId) {
    const a = attempts.get(tabId);
    if (a) {
      a.password = null; // drop our reference as soon as it isn't needed
      attempts.delete(tabId);
    }
  }

  function liveAttempt(tabId) {
    const a = attempts.get(tabId);
    if (a && a.expires < now()) {
      dropAttempt(tabId);
      return null;
    }
    return a || null;
  }

  function validField(v) {
    return v === null || (typeof v === "string" && v.length > 0 && v.length <= 1024);
  }

  function handleAttempt(msg, sender) {
    const origin = sender.origin;
    const tabId = sender.tab.id;
    if (!origin.startsWith("https://") || !validField(msg.username) || !validField(msg.password)) {
      return { ok: false };
    }
    // A new attempt replaces the last one, but another site's frame in the same tab (an ad, a widget)
    // can't cancel a pending sign-in.
    const pending = liveAttempt(tabId);
    if (pending && pending.frameId !== sender.frameId && pending.origin !== origin) {
      return { ok: false };
    }
    dropAttempt(tabId);
    if (msg.password === null) {
      if (msg.username === null) {
        return { ok: false };
      }
      // Username page of a two-step login: remembered for the password page (username only).
      saveTwoStep.set(tabId, { origin, username: msg.username, expires: now() + TWO_STEP_MS });
      return { ok: true };
    }
    let username = msg.username;
    const earlier = saveTwoStep.get(tabId);
    if (earlier && (earlier.origin !== origin || earlier.expires < now())) {
      saveTwoStep.delete(tabId);
    } else if (earlier && username === null) {
      username = earlier.username;
    }
    const attempt = {
      tabId,
      frameId: sender.frameId,
      documentId: sender.documentId,
      origin,
      username,
      password: msg.password,
      expires: now() + ATTEMPT_MS,
    };
    attempts.set(tabId, attempt);
    setTimer(() => {
      if (attempts.get(tabId) === attempt) {
        dropAttempt(tabId);
      }
    }, ATTEMPT_MS + 1000);
    return { ok: true };
  }

  async function offer(attempt) {
    attempts.delete(attempt.tabId);
    const { origin, username, password } = attempt;
    attempt.password = null;
    saveTwoStep.delete(attempt.tabId);
    if (saving) {
      return; // at most one save window at a time
    }
    saving = true;
    try {
      const top = attempt.frameId === 0 ? origin : await askTopOrigin(attempt.tabId);
      const inside = top === origin ? null : (siteName(top) ?? "another site");
      await askHost({ type: "logins.save", origin, username, password, inside });
    } finally {
      saving = false;
    }
  }

  // The attempt's own document says its password field went away (single-page sites).
  function handleGone(sender) {
    const a = liveAttempt(sender.tab.id);
    if (
      a &&
      a.frameId === sender.frameId &&
      a.origin === sender.origin &&
      a.documentId === sender.documentId
    ) {
      offer(a).catch(() => {});
    }
    return { ok: true };
  }

  // The tab finished loading a page: if a sign-in is waiting, ask the attempt's frame whether a
  // password field is still on screen. None: the sign-in worked.
  async function pageLoaded(tabId) {
    const a = liveAttempt(tabId);
    if (!a) {
      return;
    }
    const reply = await checkFrame(tabId, a.frameId);
    if (
      attempts.get(tabId) === a &&
      liveAttempt(tabId) &&
      isPlainObject(reply) &&
      reply.password === false
    ) {
      await offer(a);
    }
  }

  function forgetTab(tabId) {
    dropAttempt(tabId);
    saveTwoStep.delete(tabId);
    twoStep.delete(tabId);
    for (const [token, t] of tokens) {
      if (t.tabId === tabId) {
        tokens.delete(token);
      }
    }
  }

  return {
    handleContent,
    handlePicker,
    forgetTab,
    pageLoaded,
    pendingTabs: () => [...attempts.keys()],
  };
}
