// The account list (picker.html), shown in an iframe under the login field. It is an extension page,
// so the website can't read or click it. It only knows its one-time token; the service worker decides
// which accounts it may show (logins-bg.js).
(() => {
  const token = location.hash.slice(1);
  const list = document.getElementById("accounts");
  const status = document.getElementById("status");

  const send = (message) => chrome.runtime.sendMessage({ ...message, token }).catch(() => ({}));
  const close = () => send({ type: "picker.close" });

  function render(reply) {
    if (!reply || !reply.ok) {
      status.textContent = "This list has expired. Click the PlugPass icon again.";
      return;
    }
    document.getElementById("site").textContent = reply.site || "";
    if (reply.inside) {
      const note = document.getElementById("inside");
      note.textContent = `${reply.site} login, inside ${reply.inside}`;
      note.hidden = false;
    }
    for (const account of reply.accounts) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.setAttribute("role", "option");
      const avatar = document.createElement("span");
      avatar.className = "avatar";
      avatar.textContent = account.username.slice(0, 1).toUpperCase();
      const name = document.createElement("span");
      name.className = "name";
      name.textContent = account.username;
      button.append(avatar, name);
      button.addEventListener("click", async (event) => {
        if (!event.isTrusted) {
          return;
        }
        status.textContent = "Filling…";
        const r = await send({ type: "picker.choose", login: account.id });
        if (!r || !r.ok) {
          status.textContent = "PlugPass couldn't fill this login.";
        }
      });
      item.append(button);
      list.append(item);
    }
    const first = list.querySelector("button");
    if (first) {
      first.focus();
    }
  }

  document.addEventListener("keydown", (event) => {
    const buttons = Array.from(list.querySelectorAll("button"));
    const at = buttons.indexOf(document.activeElement);
    if (event.key === "Escape") {
      close();
    } else if (event.key === "ArrowDown" && buttons.length) {
      buttons[(at + 1) % buttons.length].focus();
      event.preventDefault();
    } else if (event.key === "ArrowUp" && buttons.length) {
      buttons[(at - 1 + buttons.length) % buttons.length].focus();
      event.preventDefault();
    }
  });

  send({ type: "picker.accounts" }).then(render);
})();
