// Saved logins, page side (isolated-world content script, every https frame; needs detect.js).
// Puts the PlugPass icon in each login form's username field (or the password field on a
// password-only page). A trusted click asks the service worker for this frame's logins; it fills at
// once (one account) or opens the account list (picker.html, an extension page in an iframe the page
// can't script). Never fills on page load, never submits the form.
/* global PlugPassDetect */
// eslint-disable-next-line no-unused-vars
const PlugPassLogins = (() => {
  const ICON_SIZE = 20;
  const ROW_HEIGHT = 36;
  const LIST_CHROME = 50; // picker header + padding; the list scrolls if a note takes room
  const MAX_ROWS = 6;
  const NOTE_HEIGHT = 30;
  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;

  // Sets a field's value the way typing does, so page frameworks (React etc.) see the change.
  function fillField(el, value) {
    if (typeof value !== "string") {
      return;
    }
    el.focus();
    valueSetter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // Where a login form sends what's typed into it: a site other than this page's own means
  // PlugPass won't fill it (for example a form injected into a page that posts elsewhere).
  // javascript: and same-page actions are fine.
  function postsElsewhere(login, win) {
    const field = login.password || login.username;
    const form = field.form;
    if (!form) {
      return null;
    }
    // Element.prototype.getAttribute: a page can't clobber it with a field named "getAttribute".
    const attr = (el, name) => win.Element.prototype.getAttribute.call(el, name) || "";
    const targets = [attr(form, "action")];
    // Every submit button of this form, also one placed elsewhere with form="..." (its .form
    // resolves that); a button of another form doesn't count.
    for (const b of win.document.querySelectorAll("button[formaction], input[formaction]")) {
      if (b.form === form) {
        targets.push(attr(b, "formaction"));
      }
    }
    for (const t of targets) {
      let u;
      try {
        u = new URL(t || win.location.href, win.document.baseURI);
      } catch {
        return "an unknown site";
      }
      if ((u.protocol === "https:" || u.protocol === "http:") && u.origin !== win.location.origin) {
        return u.host;
      }
    }
    return null;
  }

  function needOf(login) {
    if (login.username && login.password) {
      return "both";
    }
    return login.password ? "password" : "username";
  }

  // In a frame, the login box must really be on screen: not covered, transparent or hidden by the
  // page around it. Checked on our own icon (it sits on the field and is fully opaque), with
  // IntersectionObserver v2. If the browser can't tell, the answer is no. The top frame's own page
  // gains nothing from tricks (the logins are its own), so it isn't checked there.
  function onScreen(win, target) {
    if (win === win.top) {
      return Promise.resolve(true);
    }
    return new Promise((resolve) => {
      if (typeof win.IntersectionObserver !== "function") {
        resolve(false);
        return;
      }
      let done = false;
      const finish = (answer, io) => {
        if (!done) {
          done = true;
          io.disconnect();
          resolve(answer);
        }
      };
      const io = new win.IntersectionObserver(
        (entries) => finish(entries[entries.length - 1].isVisible === true, io),
        { trackVisibility: true, delay: 100 },
      );
      io.observe(target);
      win.setTimeout(() => finish(false, io), 1500);
    });
  }

  const STYLE = `
    :host { all: initial; }
    button {
      position: fixed; width: ${ICON_SIZE}px; height: ${ICON_SIZE}px; padding: 0; margin: 0;
      border: 0; border-radius: 5px; background: #1f6feb; color: #fff; cursor: pointer;
      display: flex; align-items: center; justify-content: center; z-index: 2147483647;
    }
    button:hover { background: #1158c7; }
    button:focus-visible { outline: 2px solid #1f6feb; outline-offset: 2px; }
    button svg { width: 14px; height: 14px; }
    .tip {
      position: fixed; z-index: 2147483647; max-width: 260px; padding: 6px 9px; border-radius: 6px;
      background: #24292f; color: #fff; font: 12px/1.35 system-ui, sans-serif;
      box-shadow: 0 2px 8px rgba(0,0,0,.25);
    }
    iframe {
      position: fixed; z-index: 2147483647; border: 0; border-radius: 8px; background: #fff;
      box-shadow: 0 4px 18px rgba(0,0,0,.28); color-scheme: normal;
    }`;
  const KEY_SVG =
    '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="5" cy="8" r="3.2" fill="none" ' +
    'stroke="currentColor" stroke-width="1.8"/><path d="M8 8h7M12.5 8v2.5M10.5 8v2" ' +
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>';

  function start(win, chromeApi, { sizeOf = (el) => el.getBoundingClientRect() } = {}) {
    const doc = win.document;
    // A plain div: a page can't register it as a custom element and reach our closed shadow root.
    const hostEl = doc.createElement("div");
    const root = hostEl.attachShadow({ mode: "closed" });
    const style = doc.createElement("style");
    style.textContent = STYLE;
    root.appendChild(style);
    const icons = new Map(); // field -> { button, login }
    let picker = null; // { frame, token, login }
    let tip = null;

    function ensureHost() {
      if (!hostEl.isConnected) {
        doc.documentElement.appendChild(hostEl);
      }
    }

    function anchorOf(login) {
      return login.username || login.password;
    }

    function place() {
      for (const [field, { button }] of icons) {
        const r = field.getBoundingClientRect();
        const shown = field.isConnected && r.width > 0 && r.height > 0;
        button.style.display = shown ? "flex" : "none";
        if (shown) {
          button.style.left = `${r.right - ICON_SIZE - 6}px`;
          button.style.top = `${r.top + (r.height - ICON_SIZE) / 2}px`;
        }
      }
      if (picker) {
        const r = anchorOf(picker.login).getBoundingClientRect();
        picker.frame.style.left = `${r.left}px`;
        picker.frame.style.top = `${r.bottom + 4}px`;
      }
    }

    function showTip(field, text) {
      hideTip();
      const r = field.getBoundingClientRect();
      tip = doc.createElement("div");
      tip.className = "tip";
      tip.setAttribute("role", "status");
      tip.textContent = text;
      tip.style.left = `${r.left}px`;
      tip.style.top = `${r.bottom + 4}px`;
      root.appendChild(tip);
      win.setTimeout(hideTip, 4000);
    }

    function hideTip() {
      if (tip) {
        tip.remove();
        tip = null;
      }
    }

    function closePicker() {
      if (picker) {
        picker.frame.remove();
        picker = null;
      }
    }

    // Null if the login's fields can be filled right now, otherwise why not. Checked on the click
    // and again when the fill arrives (after the PIN window or the list, the page may have changed).
    function problemWith(login) {
      for (const f of [login.username, login.password]) {
        if (
          f &&
          (!f.isConnected || f.ownerDocument !== doc || !PlugPassDetect.isUsable(f, sizeOf))
        ) {
          return "The login form changed. Click the PlugPass icon again.";
        }
      }
      if (login.password && login.password.type !== "password") {
        return "The password field no longer hides what's typed. PlugPass won't fill it.";
      }
      const elsewhere = postsElsewhere(login, win);
      if (elsewhere) {
        return `This form sends your login to another site (${elsewhere}). PlugPass won't fill it.`;
      }
      return null;
    }

    async function fill(login, values, button) {
      const field = anchorOf(login);
      const problem = problemWith(login);
      if (problem) {
        showTip(field, problem);
        return false;
      }
      if (!(await onScreen(win, button))) {
        showTip(field, "PlugPass can't fill here: the login box is covered or hidden.");
        return false;
      }
      if (login.username) {
        fillField(login.username, values.username);
      }
      if (login.password) {
        fillField(login.password, values.password);
      }
      return true;
    }

    function openPicker(login, token, count, button) {
      closePicker();
      const frame = doc.createElement("iframe");
      frame.src = `${chromeApi.runtime.getURL("picker.html")}#${token}`;
      frame.title = "PlugPass: choose an account";
      const width = Math.max(anchorOf(login).getBoundingClientRect().width, 260);
      frame.style.width = `${Math.min(width, 360)}px`;
      const note = win === win.top ? 0 : NOTE_HEIGHT; // "login, inside <site>" in frames
      frame.style.height = `${Math.min(count, MAX_ROWS) * ROW_HEIGHT + LIST_CHROME + note}px`;
      root.appendChild(frame);
      picker = { frame, token, login, button };
      place();
    }

    async function onIconClick(event, login, button) {
      event.preventDefault();
      event.stopPropagation();
      // Only a real click by the person; a page script's synthetic click is ignored.
      if (!event.isTrusted) {
        return;
      }
      const field = anchorOf(login);
      const problem = problemWith(login);
      if (problem) {
        showTip(field, problem);
        return;
      }
      if (!(await onScreen(win, button))) {
        showTip(field, "PlugPass can't fill here: the login box is covered or hidden.");
        return;
      }
      let reply;
      try {
        reply = await chromeApi.runtime.sendMessage({ type: "logins.open", need: needOf(login) });
      } catch {
        reply = { action: "error", message: "PlugPass isn't available. Reload the page." };
      }
      if (!reply) {
        return;
      }
      if (reply.action === "fill") {
        await fill(login, reply, button);
      } else if (reply.action === "pick") {
        openPicker(login, reply.token, reply.count, button);
      } else if (reply.action === "none") {
        showTip(field, "No saved login for this site on your PlugPass drive.");
      } else if (reply.action === "error") {
        showTip(field, String(reply.message || "PlugPass couldn't fill this login."));
      }
    }

    function scan() {
      const logins = PlugPassDetect.findLogins(doc, sizeOf);
      const seen = new Set();
      for (const login of logins) {
        const field = anchorOf(login);
        seen.add(field);
        if (icons.has(field)) {
          icons.get(field).login = login;
          continue;
        }
        ensureHost();
        const button = doc.createElement("button");
        button.type = "button";
        button.title = "Fill with PlugPass";
        button.setAttribute("aria-label", "Fill with PlugPass");
        button.innerHTML = KEY_SVG; // fixed markup, no page data
        const entry = { button, login };
        button.addEventListener("click", (e) => onIconClick(e, entry.login, button));
        root.appendChild(button);
        icons.set(field, entry);
      }
      for (const [field, { button }] of icons) {
        if (!seen.has(field)) {
          button.remove();
          icons.delete(field);
        }
      }
      place();
    }

    chromeApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (sender.id !== chromeApi.runtime.id || !msg || typeof msg.type !== "string") {
        return false;
      }
      if (msg.type === "logins.whoami") {
        if (win === win.top) {
          sendResponse(win.location.origin);
        }
        return false;
      }
      if (!picker || msg.token !== picker.token) {
        return false;
      }
      const { login, button } = picker;
      closePicker();
      if (msg.type === "logins.fill") {
        fill(login, msg, button);
      } else if (msg.type === "logins.close" && typeof msg.message === "string") {
        showTip(anchorOf(login), msg.message);
      }
      return false;
    });

    let pending = 0;
    const rescan = () => {
      if (!pending) {
        pending = win.setTimeout(() => {
          pending = 0;
          scan();
        }, 300);
      }
    };
    new win.MutationObserver(rescan).observe(doc.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["type", "style", "class", "hidden", "disabled"],
    });
    win.addEventListener("scroll", place, true);
    win.addEventListener("resize", place);
    doc.addEventListener("keydown", (e) => e.key === "Escape" && closePicker(), true);
    doc.addEventListener("mousedown", (e) => e.target !== hostEl && closePicker(), true);
    scan();
    return { scan, fill, icons: () => icons, picker: () => picker, host: hostEl };
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id) {
    try {
      start(window, chrome);
    } catch {
      // A page that breaks our setup just doesn't get the PlugPass icon.
    }
  }
  return { fillField, onScreen, postsElsewhere, start };
})();
