// HARNESS ONLY (loaded by tools/serve-test-pages.mjs with ?harness): a stand-in for the PlugPass
// extension's chrome.runtime and service worker, with fake logins, so the icon, account list and fill
// can be tried in any browser. It does NOT check origins or tokens like the real service worker
// (logins-bg.js, tested in tests/logins-bg.test.js); it only drives the UI.
(() => {
  const FAKE = new Map([
    [
      "plain.html",
      [
        { id: "a1", username: "alice@example.com", password: "alice-pass-1" },
        { id: "b2", username: "bob@example.com", password: "bob-pass-2" },
      ],
    ],
    ["framework.html", [{ id: "f1", username: "frank", password: "frank-pass" }]],
    ["decoys.html", [{ id: "d1", username: "dora", password: "dora-pass" }]],
    [
      "two-step.html",
      [
        { id: "t1", username: "tina@example.com", password: "tina-pass" },
        { id: "t2", username: "tom@example.com", password: "tom-pass" },
      ],
    ],
  ]);
  FAKE.set("two-step-password.html", FAKE.get("two-step.html"));
  const page = location.pathname.split("/").pop();
  const listeners = [];
  const isPicker = page === "picker.html";
  const pageWindow = isPicker ? window.parent : window;
  if (!pageWindow.__plugpassFake) {
    // Two-step memory lives in sessionStorage so it survives the move to the password page.
    pageWindow.__plugpassFake = { tokens: new Map() };
  }
  const state = pageWindow.__plugpassFake;
  const lastPick = () => JSON.parse(sessionStorage.getItem("plugpass-fake-pick") || "null");

  // Save after login: shows what the real service worker would offer (never the password). The
  // attempt is kept in sessionStorage (username only) so a form that goes to a new page can be shown.
  const SAVE_KEY = "plugpass-fake-attempt";
  function showOffer(username) {
    const note = document.createElement("p");
    note.className = "plugpass-fake-offer";
    note.textContent = `Harness: PlugPass would offer to save the login "${username || "(no username)"}".`;
    document.body.prepend(note);
  }
  if (!isPicker) {
    const pendingAttempt = JSON.parse(sessionStorage.getItem(SAVE_KEY) || "null");
    sessionStorage.removeItem(SAVE_KEY);
    setTimeout(() => {
      const visible = [...document.querySelectorAll("input[type=password]")].some(
        (f) => f.getClientRects().length > 0,
      );
      if (pendingAttempt && Date.now() - pendingAttempt.at < 30000 && !visible) {
        showOffer(pendingAttempt.username);
      }
    }, 1000);
  }

  async function sendMessage(msg) {
    if (msg.type === "logins.attempt") {
      const attempt = { username: msg.username, at: Date.now() };
      sessionStorage.setItem(SAVE_KEY, JSON.stringify(attempt));
      state.lastAttempt = attempt;
      return undefined;
    }
    if (msg.type === "logins.gone") {
      sessionStorage.removeItem(SAVE_KEY);
      if (state.lastAttempt) showOffer(state.lastAttempt.username);
      return undefined;
    }
    if (msg.type === "logins.open") {
      const accounts = FAKE.get(page) || [];
      const remembered = lastPick();
      if (msg.need === "password" && remembered) {
        sessionStorage.removeItem("plugpass-fake-pick");
        return { action: "fill", password: remembered.password };
      }
      if (!accounts.length) return { action: "none" };
      if (accounts.length === 1) {
        const [a] = accounts;
        return { action: "fill", username: a.username, password: a.password };
      }
      const token = `fake-${Math.random().toString(36).slice(2)}`;
      state.tokens.set(token, { accounts, need: msg.need });
      return { action: "pick", token, count: accounts.length };
    }
    const t = state.tokens.get(msg.token);
    if (!t) return { ok: false };
    if (msg.type === "picker.accounts") {
      return {
        ok: true,
        site: pageWindow.location.host,
        inside: pageWindow === pageWindow.top ? null : "the page around this frame",
        accounts: t.accounts.map(({ id, username }) => ({ id, username })),
      };
    }
    const deliver = (m) => pageWindow.__plugpassDeliver(m);
    if (msg.type === "picker.close") {
      state.tokens.delete(msg.token);
      deliver({ type: "logins.close", token: msg.token });
      return { ok: true };
    }
    if (msg.type === "picker.choose") {
      const login = t.accounts.find((a) => a.id === msg.login);
      state.tokens.delete(msg.token);
      if (t.need === "username") {
        pageWindow.sessionStorage.setItem("plugpass-fake-pick", JSON.stringify(login));
        deliver({ type: "logins.fill", token: msg.token, username: login.username });
      } else {
        const { username, password } = login;
        deliver({ type: "logins.fill", token: msg.token, username, password });
      }
      return { ok: true };
    }
    return { ok: false };
  }

  window.__plugpassDeliver = (m) => {
    for (const fn of listeners) fn(m, { id: "fake-plugpass" }, () => {});
  };
  window.chrome = {
    runtime: {
      id: "fake-plugpass",
      getURL: (p) => `/extension/${p}?harness`,
      sendMessage,
      onMessage: { addListener: (fn) => listeners.push(fn) },
    },
  };
})();
