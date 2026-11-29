// Save after login, page side (isolated-world content script, every https frame; needs detect.js and
// logins.js). Notices when the person signs in by typing, and tells the service worker:
// - logins.attempt { username, password }: a sign-in attempt, read from the login form's fields at
//   the moment it was sent (password null on a username-only page, the first step of a two-step login);
// - logins.gone: the password field of that attempt went away (removed or hidden) and stayed away,
//   which is how a single-page site shows that the sign-in worked.
// It also answers logins.check from the service worker (after the tab loaded a new page): is there a
// visible password field in this frame now?
//
// Rules (docs/phase8-plan.md):
// - An attempt must follow a real (trusted) click or key press inside that login form, within 1 second.
//   A page script's submit(), requestSubmit() or synthetic click doesn't count.
// - Nothing is read from the fields before an attempt; an empty password is ignored; fields over 1024
//   characters, forms that send to another site, opaque origins and sign-up or change-password forms
//   (detect.js finds no login there) give no attempt.
// - The service worker decides whether to offer; this script never shows anything itself.
/* global PlugPassDetect, PlugPassLogins */
// eslint-disable-next-line no-unused-vars
const PlugPassSave = (() => {
  const GESTURE_MS = 1000;
  const MAX_FIELD = 1024;
  const valueGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").get;

  function start(
    win,
    chromeApi,
    {
      sizeOf = (el) => el.getBoundingClientRect(),
      trusted = (e) => e.isTrusted === true,
      now = () => Date.now(),
      watchMs = 30000, // how long after an attempt the form may go away
      goneMs = 2000, // how long it must stay away (a form hidden during the request comes back)
      pollMs = 500,
      settleMs = [1000, 2500], // logins.check: no password field at each of these times
    } = {},
  ) {
    const doc = win.document;
    let gesture = null; // { scope, at }
    let lastAttempt = null; // { scope, at }
    let watch = null; // { field, timer }

    function scopeOf(el) {
      return (el && (el.form || (el.closest && el.closest("form")))) || doc;
    }

    function loginIn(scope) {
      return PlugPassDetect.findLogins(doc, sizeOf).find(
        (l) => scopeOf(l.password || l.username) === scope,
      );
    }

    function visiblePassword() {
      return Array.from(doc.querySelectorAll("input[type=password]")).some((f) =>
        PlugPassDetect.isUsable(f, sizeOf),
      );
    }

    function isButton(el) {
      const b = el && el.closest && el.closest("button, input, [role=button]");
      if (!b) {
        return null;
      }
      if (b.tagName === "INPUT") {
        return ["submit", "button", "image"].includes((b.type || "").toLowerCase()) ? b : null;
      }
      return b;
    }

    function stopWatch() {
      if (watch) {
        win.clearInterval(watch.timer);
        watch = null;
      }
    }

    // After an attempt: did the password field go away (and stay away for goneMs)?
    function watchField(field) {
      stopWatch();
      const started = now();
      let goneSince = null;
      const timer = win.setInterval(() => {
        const gone = !field.isConnected || !PlugPassDetect.isUsable(field, sizeOf);
        const t = now();
        if (!gone) {
          goneSince = null;
          if (t - started > watchMs) {
            stopWatch(); // still on screen: the sign-in didn't work
          }
          return;
        }
        if (goneSince === null) {
          if (t - started > watchMs) {
            stopWatch();
            return;
          }
          goneSince = t;
        }
        if (t - goneSince >= goneMs) {
          stopWatch();
          send({ type: "logins.gone" });
        }
      }, pollMs);
      watch = { field, timer };
    }

    function send(msg) {
      try {
        const p = chromeApi.runtime.sendMessage(msg);
        if (p && typeof p.catch === "function") {
          p.catch(() => {});
        }
      } catch {
        // The extension was reloaded: nothing to do.
      }
    }

    function read(field) {
      if (!field) {
        return null;
      }
      const v = valueGetter.call(field);
      return typeof v === "string" ? v : null;
    }

    // A sign-in attempt in this scope (a form, or the page for form-less logins).
    function attempt(scope) {
      if (!win.location.origin || win.location.origin === "null") {
        return;
      }
      const t = now();
      if (!gesture || gesture.scope !== scope || t - gesture.at > GESTURE_MS) {
        return; // not right after a real click or key press in this form
      }
      if (lastAttempt && lastAttempt.scope === scope && t - lastAttempt.at <= GESTURE_MS) {
        return; // the click and the submit it causes are one attempt
      }
      const login = loginIn(scope);
      if (!login || PlugPassLogins.postsElsewhere(login, win)) {
        return;
      }
      const username = read(login.username);
      const password = read(login.password);
      if (login.password ? !password : !username) {
        return;
      }
      if ((username || "").length > MAX_FIELD || (password || "").length > MAX_FIELD) {
        return;
      }
      lastAttempt = { scope, at: t };
      send({ type: "logins.attempt", username: username || null, password: password || null });
      if (login.password) {
        watchField(login.password);
      } else {
        stopWatch();
      }
    }

    function onGesture(e) {
      if (!trusted(e)) {
        return;
      }
      const scope = scopeOf(e.target);
      gesture = { scope, at: now() };
      if (e.type === "click" && isButton(e.target)) {
        attempt(scope);
      } else if (
        e.type === "keydown" &&
        e.key === "Enter" &&
        e.target &&
        e.target.tagName === "INPUT"
      ) {
        attempt(scope);
      }
    }

    doc.addEventListener("click", onGesture, true);
    doc.addEventListener("keydown", onGesture, true);
    doc.addEventListener("submit", (e) => attempt(scopeOf(e.target)), true);

    chromeApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (sender.id !== chromeApi.runtime.id || !msg || msg.type !== "logins.check") {
        return false;
      }
      let left = settleMs.length;
      let seen = visiblePassword();
      for (const ms of settleMs) {
        win.setTimeout(() => {
          seen = seen || visiblePassword();
          left -= 1;
          if (left === 0) {
            sendResponse({ password: seen });
          }
        }, ms);
      }
      if (!settleMs.length) {
        sendResponse({ password: seen });
      }
      return true;
    });

    return { attempt, watching: () => watch !== null };
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id) {
    try {
      start(window, chrome);
    } catch {
      // A page that breaks our setup just doesn't get the save offer.
    }
  }
  return { start };
})();
