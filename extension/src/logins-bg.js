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

export const TOKEN_MS = 2 * 60 * 1000;
export const TWO_STEP_MS = 5 * 60 * 1000;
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
  now = Date.now,
  newToken = () => crypto.randomUUID(),
}) {
  const tokens = new Map(); // token -> { tabId, frameId, origin, need, accounts, expires }
  const twoStep = new Map(); // tabId -> { origin, login, expires }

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
    if (list.accounts.length === 1) {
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

  function forgetTab(tabId) {
    twoStep.delete(tabId);
    for (const [token, t] of tokens) {
      if (t.tabId === tabId) {
        tokens.delete(token);
      }
    }
  }

  return { handleContent, handlePicker, forgetTab };
}
