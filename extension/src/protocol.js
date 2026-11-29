// Messages between the extension and the PlugPass helper app (Chrome native messaging).
// The helper app is registered under this name; see docs/spec.md.
export const HOST_NAME = "com.plugpass.host";

// Pages whose security-key (WebAuthn) requests PlugPass handles: the bridge content script's matches
// in manifest.json, as origins (tests/extension.test.js keeps the two in step).
export const WEBAUTHN_ORIGINS = [
  "https://accounts.google.com",
  "https://myaccount.google.com",
  "https://webauthn.io",
];

// The helper app refuses requests larger than this (host/src/NativeHost.cs, MaxRequestBytes).
export const MAX_MESSAGE_BYTES = 64 * 1024;

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

// A reply from the helper app must be a plain object with a known status, nothing else.
export function isValidHostReply(msg) {
  if (!isPlainObject(msg)) {
    return false;
  }
  if (msg.status === "ok") {
    return isPlainObject(msg.credential) && isPlainObject(msg.credential.response);
  }
  return msg.status === "error" && typeof msg.name === "string";
}

// A request from the content script: create/get with JSON-safe options of a sane size.
export function isValidPageRequest(msg) {
  if (!isPlainObject(msg) || (msg.type !== "create" && msg.type !== "get")) {
    return false;
  }
  if (!isPlainObject(msg.options)) {
    return false;
  }
  return JSON.stringify(msg.options).length < MAX_MESSAGE_BYTES - 1024;
}

// Every request to the helper carries the extension's version, so after an upgrade a helper that
// is newer than the still-loaded extension can say "reload the extension" (host/src/NativeHost.cs).
export function withVersion(request, version) {
  return { ...request, extVersion: version };
}

// "Let the browser handle it": the page hook then calls the browser's own WebAuthn.
export function fallbackReply(message) {
  return { status: "error", name: "NotAllowedError", message, fallback: true };
}
