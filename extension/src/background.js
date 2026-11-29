// PlugPass service worker.
// - WebAuthn: receives requests from the Google-page content script and forwards them to the helper
//   app over native messaging, adding the page's origin as the browser reports it.
// - Saved logins: one long-lived port to the helper app (connectNative), so the PIN is asked once and
//   the helper stays unlocked until the drive is pulled, the PC locked or the browser closed. See
//   logins-bg.js for who may ask for what.
import {
  HOST_NAME,
  WEBAUTHN_ORIGINS,
  isValidHostReply,
  isValidPageRequest,
  fallbackReply,
  withVersion,
} from "./protocol.js";
import { createLoginBroker } from "./logins-bg.js";

const HOST_TIMEOUT_MS = 4 * 60 * 1000;
const VERSION = chrome.runtime.getManifest().version;
let port = null;
let seq = 0;
const pending = new Map(); // seq -> resolve

function askHost(request) {
  if (!port) {
    port = chrome.runtime.connectNative(HOST_NAME);
    port.onMessage.addListener((reply) => {
      const resolve = reply && pending.get(reply.seq);
      if (resolve) {
        pending.delete(reply.seq);
        resolve(reply);
      }
    });
    port.onDisconnect.addListener(() => {
      port = null;
      for (const resolve of pending.values()) {
        resolve({
          status: "error",
          name: "NotAllowedError",
          message: "The PlugPass helper app stopped.",
        });
      }
      pending.clear();
    });
  }
  return new Promise((resolve) => {
    seq += 1;
    const mine = seq;
    // The PIN window waits up to 3 minutes; past that the helper is stuck: give up.
    const timer = setTimeout(() => {
      if (pending.delete(mine)) {
        resolve({
          status: "error",
          name: "TimeoutError",
          message: "The PlugPass helper app didn't answer.",
        });
      }
    }, HOST_TIMEOUT_MS);
    pending.set(mine, (reply) => {
      clearTimeout(timer);
      resolve(reply);
    });
    port.postMessage(withVersion({ ...request, seq: mine }, VERSION));
  });
}

const broker = createLoginBroker({
  extensionId: chrome.runtime.id,
  askHost,
  sendToFrame: (tabId, { frameId, documentId }, message) => {
    const options = documentId ? { documentId } : { frameId };
    chrome.tabs.sendMessage(tabId, message, options).catch(() => {});
  },
  askTopOrigin: (tabId) =>
    chrome.tabs
      .sendMessage(tabId, { type: "logins.whoami" }, { frameId: 0 })
      .then((r) => (typeof r === "string" ? r : null))
      .catch(() => null),
  // Save after login: after the tab loaded a page, is a password field still on screen in the frame
  // that signed in? (Any document in that frame: the sign-in usually moved it to a new page.)
  checkFrame: (tabId, frameId) =>
    chrome.tabs
      .sendMessage(tabId, { type: "logins.check" }, { frameId })
      .then((r) => (r && typeof r.password === "boolean" ? { password: r.password } : null))
      .catch(() => null),
});

chrome.tabs.onRemoved.addListener((tabId) => broker.forgetTab(tabId));
// No "tabs" permission needed: status is given to every extension, the address isn't.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "complete") {
    broker.pageLoaded(tabId).catch(() => {});
  }
});

function handleWebAuthn(msg, sender, sendResponse) {
  // Only our own content scripts, in a tab's top frame, with a browser-supplied origin.
  // ...and only from the pages the WebAuthn bridge runs on (the logins script runs everywhere).
  if (
    sender.id !== chrome.runtime.id ||
    !sender.tab ||
    sender.frameId !== 0 ||
    !WEBAUTHN_ORIGINS.includes(sender.origin)
  ) {
    return false;
  }
  if (!isValidPageRequest(msg)) {
    sendResponse(fallbackReply("Unsupported request."));
    return false;
  }
  chrome.runtime
    .sendNativeMessage(
      HOST_NAME,
      withVersion({ type: msg.type, origin: sender.origin, options: msg.options }, VERSION),
    )
    .then((reply) =>
      sendResponse(isValidHostReply(reply) ? reply : fallbackReply("Unexpected reply.")),
    )
    .catch(() => sendResponse(fallbackReply("The PlugPass helper app is not installed.")));
  return true; // reply comes asynchronously
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const type = msg && typeof msg.type === "string" ? msg.type : "";
  if (type.startsWith("logins.")) {
    broker.handleContent(msg, sender).then(sendResponse);
    return true;
  }
  if (type.startsWith("picker.")) {
    broker.handlePicker(msg, sender).then(sendResponse);
    return true;
  }
  return handleWebAuthn(msg, sender, sendResponse);
});
