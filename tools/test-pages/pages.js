// Helpers for PlugPass's local test pages (not part of the extension).
// eslint-disable-next-line no-unused-vars
const PlugPassTestPage = (() => {
  // Shows what a submitted form held, so a manual test can see that a fill "took".
  for (const form of document.querySelectorAll("form")) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const out = document.getElementById("result");
      if (!out) return;
      const user = form.querySelector("input:not([type=password])");
      const pw = form.querySelector("input[type=password]");
      out.textContent = `submitted: username="${user ? user.value : ""}" password length=${pw ? pw.value.length : 0}`;
    });
  }

  // Imitates React's value tracking: setting input.value through the element records the value, so
  // a following input event looks like "no change" and the page's state isn't updated.
  function trackLikeReact(ids) {
    const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    const state = new Map();
    const render = () => {
      document.getElementById("state").textContent =
        `state: username="${state.get("user") || ""}" password length=${(state.get("pw") || "").length}`;
    };
    for (const id of ids) {
      const el = document.getElementById(id);
      let tracked = native.get.call(el);
      Object.defineProperty(el, "value", {
        configurable: true,
        get() {
          return native.get.call(this);
        },
        set(v) {
          tracked = String(v);
          native.set.call(this, v);
        },
      });
      el.addEventListener("input", () => {
        const now = native.get.call(el);
        if (now !== tracked) {
          tracked = now;
          state.set(id, now);
          render();
        }
      });
    }
  }

  return { trackLikeReact };
})();
