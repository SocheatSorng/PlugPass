// Finds login fields on a page: for each login form, the username field and the password field.
// A username-only page (the first step of a two-step login) gives { username, password: null }.
// Classic content script (no imports): defines PlugPassDetect for logins.js; tests load it in jsdom.
//
// Only fields a person can see and type in count: hidden, disabled, read-only, transparent or tiny
// fields are skipped, so a page can't hide a decoy field for PlugPass to fill.
// eslint-disable-next-line no-unused-vars
const PlugPassDetect = (() => {
  const TEXT_TYPES = new Set(["text", "email", "tel", ""]);
  const USERNAME_HINT = /user|e-?mail|login|account|phone|ident/i;
  const NOT_USERNAME = /search|query|captcha|otp|code|coupon|promo|zip|postal|city/i;
  const SIGN_IN = /log[\s_-]?in|sign[\s_-]?in|log[\s_-]?on|\bauth(?!or)|\bsession|\bsso\b/i;
  const NOT_SIGN_IN =
    /sign[\s_-]?up|regist|subscri|newsletter|\bjoin\b|create|wait[\s_-]?list|get[\s_-]?started|trial|enrol/i;
  const LOGIN_FIELD = /login|logon|signin|ident|username|user[\s_-]?id/i;
  const MIN_SIZE = 4; // px; smaller fields are treated as hidden

  function hints(el) {
    return [
      el.name,
      el.id,
      el.getAttribute("autocomplete"),
      el.getAttribute("aria-label"),
      el.placeholder,
    ]
      .filter(Boolean)
      .join(" ");
  }

  function autocomplete(el) {
    return (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  }

  // Visible and usable: in the layout, not transparent, not tiny, enabled and editable.
  function isUsable(el, sizeOf) {
    if (el.disabled || el.readOnly || el.hidden || el.type === "hidden") {
      return false;
    }
    const win = el.ownerDocument.defaultView;
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      const style = win.getComputedStyle(n);
      if (
        n.hidden ||
        style.display === "none" ||
        style.visibility === "hidden" ||
        style.visibility === "collapse" ||
        Number(style.opacity) < 0.1
      ) {
        return false;
      }
    }
    const size = sizeOf(el);
    return size.width >= MIN_SIZE && size.height >= MIN_SIZE;
  }

  function isTextField(el) {
    return (
      el.tagName === "INPUT" &&
      TEXT_TYPES.has((el.getAttribute("type") || "").toLowerCase()) &&
      !NOT_USERNAME.test(hints(el))
    );
  }

  function isPasswordField(el) {
    return (
      el.tagName === "INPUT" && el.type === "password" && !autocomplete(el).includes("new-password")
    );
  }

  function scopeOf(el) {
    return el.form || el.closest("form") || el.ownerDocument;
  }

  function inputsOf(scope) {
    return Array.from(scope.querySelectorAll("input"));
  }

  // The username for a password field: an explicit autocomplete="username"/"email" in the same form
  // wins; otherwise the last usable text field before the password field.
  function usernameFor(password, fields) {
    const before = fields.filter(
      (f) => f !== password && f.compareDocumentPosition(password) & 4, // f precedes password
    );
    const marked = fields.find(
      (f) => isTextField(f) && autocomplete(f).some((a) => a === "username" || a === "email"),
    );
    if (marked) {
      return marked;
    }
    const text = before.filter(isTextField);
    return text.length ? text[text.length - 1] : null;
  }

  // What a form says about itself: its action, name, id and label.
  function formOwnWords(form) {
    return form
      ? ["action", "name", "id", "aria-label"]
          .map((a) => form.getAttribute(a))
          .filter(Boolean)
          .join(" ")
      : "";
  }

  // The text of the form's submit buttons (not other buttons: a sign-in page often has a separate
  // "Create account" button inside the same form).
  function submitWords(form) {
    if (!form) {
      return "";
    }
    const words = [];
    for (const b of form.querySelectorAll("button, input[type=submit]")) {
      const type = (b.getAttribute("type") || "submit").toLowerCase();
      if (type === "submit") {
        words.push(b.textContent, b.getAttribute("value"), b.getAttribute("aria-label"));
      }
    }
    return words.filter(Boolean).join(" ");
  }

  // A form with no password field and a single text field that looks like a username: the first
  // step of a two-step login. One email box alone is just as often a sign-up or newsletter box, so:
  // - a strong sign-in sign counts on its own: autocomplete="username", a form whose action, name or
  //   id says sign-in, or a field named for login (Google, Microsoft, Amazon);
  // - otherwise sign-up wording on the form, its submit button or the field rules it out, and
  //   "sign in" on the submit button or in the page address is needed.
  function usernameOnly(fields) {
    const text = fields.filter(isTextField);
    if (text.length !== 1) {
      return null;
    }
    const f = text[0];
    const ac = autocomplete(f);
    const looksLikeUsername =
      ac.includes("username") ||
      ac.includes("email") ||
      f.getAttribute("type") === "email" ||
      USERNAME_HINT.test(hints(f));
    if (!looksLikeUsername) {
      return null;
    }
    const form = f.form || f.closest("form");
    const own = formOwnWords(form);
    const strong =
      ac.includes("username") ||
      (SIGN_IN.test(own) && !NOT_SIGN_IN.test(own)) ||
      LOGIN_FIELD.test(hints(f));
    if (strong) {
      return f;
    }
    const submit = submitWords(form);
    if (NOT_SIGN_IN.test(`${own} ${submit} ${hints(f)}`)) {
      return null;
    }
    const path = (f.ownerDocument.location && f.ownerDocument.location.pathname) || "";
    return SIGN_IN.test(submit) || SIGN_IN.test(path) ? f : null;
  }

  function defaultSize(el) {
    const r = el.getBoundingClientRect();
    return { width: r.width, height: r.height };
  }

  // Returns [{ username: HTMLInputElement | null, password: HTMLInputElement | null }].
  function findLogins(doc, sizeOf = defaultSize) {
    const usable = (el) => isUsable(el, sizeOf);
    const scopes = new Map();
    for (const el of inputsOf(doc)) {
      const scope = scopeOf(el);
      if (!scopes.has(scope)) {
        scopes.set(scope, []);
      }
      scopes.get(scope).push(el);
    }
    const logins = [];
    for (const all of scopes.values()) {
      const fields = all.filter(usable);
      const passwords = fields.filter((f) => f.type === "password");
      if (passwords.length) {
        // A login has exactly one password field. Two or three (sign-up, change password) or one
        // marked new-password: nothing to fill there.
        if (passwords.length === 1 && isPasswordField(passwords[0])) {
          logins.push({ username: usernameFor(passwords[0], fields), password: passwords[0] });
        }
        continue;
      }
      const username = usernameOnly(fields);
      if (username) {
        logins.push({ username, password: null });
      }
    }
    return logins;
  }

  return { findLogins, isUsable };
})();
