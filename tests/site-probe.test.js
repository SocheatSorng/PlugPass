// Site checks, phase 11 task 1 (docs/phase11-plan.md): which saved origins get checked, how DNS and
// HTTP answers are classified, and what the real request actually sends. The real request only ever
// goes to a plain-http listener on 127.0.0.1 here (test build: PLUGPASS_PROBE_LOCAL); no test makes
// a real network request.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const exe = fileURLToPath(new URL("../bin/test/PlugPass.exe", import.meta.url));
const realExe = fileURLToPath(new URL("../bin/PlugPass.exe", import.meta.url));

function lines(args, input, program = exe) {
  const r = spawnSync(program, args, {
    input: input.map((l) => `${l}\r\n`).join(""),
    timeout: 60000,
  });
  return {
    code: r.status,
    out: r.stdout.toString().trim().split(/\r?\n/),
    err: r.stderr.toString(),
  };
}

// Async, so the listener in this process can answer while the helper waits. tls: the request is
// https (PLUGPASS_PROBE_LOCAL_TLS) instead of plain http.
function probe(port, tls = false) {
  return new Promise((resolve) => {
    const started = Date.now();
    const p = spawn(exe, ["site-probe", `127.0.0.1:${port}`], {
      env: {
        ...process.env,
        [tls ? "PLUGPASS_PROBE_LOCAL_TLS" : "PLUGPASS_PROBE_LOCAL"]: String(port),
      },
    });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.on("close", (code) => resolve({ code, result: out.trim(), ms: Date.now() - started }));
  });
}

function listen(server) {
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve(server.address().port)),
  );
}

test("test build is there", () => assert.ok(existsSync(exe), "build first: .\\build.ps1"));

test("only public https names are checked; local and private names never are", () => {
  const table = [
    ["https://github.com", "github.com"],
    ["https://accounts.example.co.uk", "accounts.example.co.uk"],
    ["https://shop.example.com:8443", "shop.example.com:8443"],
    ["https://mail.example.com:22", "skip"], // a low port other than 443: some other service
    ["https://ssh-box.example.com:1023", "skip"],
    ["https://app.example.com:1024", "app.example.com:1024"],
    ["https://GitHub.COM", "github.com"],
    ["https://bücher.de", "xn--bcher-kva.de"],
    ["https://192.168.1.1", "skip"],
    ["https://10.0.0.1:8443", "skip"],
    ["https://[::1]", "skip"],
    ["https://localhost", "skip"],
    ["https://nas", "skip"],
    ["https://router.local", "skip"],
    ["https://printer.home.arpa", "skip"],
    ["https://wiki.corp", "skip"],
    ["https://app.internal", "skip"],
    ["https://site.test", "skip"],
    ["https://gone.invalid", "skip"],
    ["https://a.example", "skip"],
    ["https://box.lan", "skip"],
    ["http://github.com", "skip"],
    ["not a url", "skip"],
  ];
  const r = lines(
    ["site-hosts"],
    table.map((t) => t[0]),
  );
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(
    r.out.map((h, i) => [table[i][0], h]),
    table,
  );
});

test("DNS answers: only 'no such name' or 'no address' is a failure; DNS trouble is unknown", () => {
  const table = [
    ["dns 0 -1", "up"],
    ["dns 9003 -1", "failed"], // DNS_ERROR_RCODE_NAME_ERROR
    ["dns 9501 0", "up"], // no A record, but AAAA
    ["dns 9501 9501", "failed"], // the name exists but has no address
    ["dns 9002 -1", "unknown"], // SERVFAIL
    ["dns 1460 -1", "unknown"], // timeout: no DNS server answering (offline)
    ["dns 9501 1460", "unknown"],
    ["dns -1 -1", "unknown"],
  ];
  const r = lines(
    ["site-classify"],
    table.map((t) => t[0]),
  );
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(
    r.out,
    table.map((t) => t[1]),
  );
});

test("HTTP answers: any status is up; only connect, timeout and TLS failures fail; a proxy's own errors are unknown", () => {
  const table = [
    ["web ProtocolError 404 false", "up"],
    ["web ProtocolError 500 false", "up"],
    ["web ProtocolError 403 false", "up"],
    ["web ConnectFailure 0 false", "failed"],
    ["web Timeout 0 false", "failed"],
    ["web TrustFailure 0 false", "failed"],
    ["web SecureChannelFailure 0 false", "failed"],
    ["web NameResolutionFailure 0 false", "unknown"],
    ["web ProxyNameResolutionFailure 0 false", "unknown"],
    ["web ReceiveFailure 0 false", "unknown"],
    ["web ConnectionClosed 0 false", "unknown"],
    ["web ConnectFailure 0 true", "unknown"],
    ["web TrustFailure 0 true", "unknown"],
    ["web ProtocolError 502 true", "unknown"],
    ["web ProtocolError 504 true", "unknown"],
    ["web ProtocolError 407 true", "unknown"],
    ["web ProtocolError 404 true", "up"],
    ["web ProtocolError 502 false", "up"],
  ];
  const r = lines(
    ["site-classify"],
    table.map((t) => t[0]),
  );
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(
    r.out,
    table.map((t) => t[1]),
  );
});

test("the real request: one HEAD, no cookies, credentials or Referer, no redirect followed", async () => {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, headers: req.headers });
    res.writeHead(301, { Location: "/elsewhere", "Set-Cookie": "a=b" });
    res.end();
  });
  const port = await listen(server);
  try {
    const r = await probe(port);
    assert.equal(r.code, 0);
    assert.equal(r.result, "up");
    assert.equal(seen.length, 1, "the redirect was followed");
    const { method, url, headers } = seen[0];
    assert.equal(method, "HEAD");
    assert.equal(url, "/");
    assert.equal(headers["user-agent"], "PlugPass-SiteCheck");
    for (const h of ["cookie", "authorization", "referer", "proxy-authorization"]) {
      assert.equal(headers[h], undefined, `${h} sent`);
    }
    assert.notEqual(headers.connection?.toLowerCase(), "keep-alive");
  } finally {
    server.close();
  }
});

test("any HTTP status counts as up", async () => {
  for (const status of [200, 403, 404, 500, 503]) {
    const server = createServer((req, res) => {
      res.writeHead(status);
      res.end();
    });
    const port = await listen(server);
    try {
      assert.equal((await probe(port)).result, "up", String(status));
    } finally {
      server.close();
    }
  }
});

test("a closed port fails", async () => {
  const server = createServer();
  const port = await listen(server);
  await new Promise((resolve) => server.close(resolve));
  assert.equal((await probe(port)).result, "failed");
});

test("a server that never answers fails after the 10-second timeout", async () => {
  const sockets = [];
  const server = createTcpServer((s) => sockets.push(s)); // accepts, says nothing
  const port = await listen(server);
  try {
    const r = await probe(port);
    assert.equal(r.result, "failed");
    assert.ok(r.ms >= 9000 && r.ms < 30000, `took ${r.ms} ms`);
  } finally {
    sockets.forEach((s) => s.destroy());
    server.close();
  }
});

// openssl from PATH or Git for Windows, to make a throwaway certificate (never committed).
function openssl() {
  for (const cmd of [
    "openssl",
    "C:/Program Files/Git/usr/bin/openssl.exe",
    "C:/Program Files/Git/mingw64/bin/openssl.exe",
  ]) {
    if (spawnSync(cmd, ["version"]).status === 0) return cmd;
  }
  return null;
}

// The bug the owner's first real check found: the exe is built without a target-framework marker,
// so .NET runs in its old mode where "SystemDefault" isn't a valid TLS setting and every https
// request died before the handshake (unknown, so every check looked offline). With a working TLS
// setup the handshake runs and Windows rejects the self-signed certificate: failed.
test("the real request does a TLS handshake (a self-signed certificate is rejected, not 'unknown')", async (t) => {
  const cmd = openssl();
  if (!cmd) return t.skip("openssl not found (Git for Windows has one)");
  const dir = mkdtempSync(join(tmpdir(), "plugpass-tls-"));
  try {
    const key = join(dir, "key.pem");
    const cert = join(dir, "cert.pem");
    const made = spawnSync(cmd, [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-keyout",
      key,
      "-out",
      cert,
    ]);
    assert.equal(made.status, 0, made.stderr.toString());
    let hello = null;
    const server = createTlsServer(
      { key: readFileSync(key), cert: readFileSync(cert) },
      (req, res) => res.end(),
    );
    server.on("tlsClientError", (err) => (hello = hello || err.code || "error"));
    server.on("secureConnection", () => (hello = hello || "connected"));
    const port = await listen(server);
    const r = await probe(port, true);
    server.close();
    assert.equal(r.result, "failed");
    assert.ok(hello, "the helper reached the TLS handshake");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a name that resolves to a sinkhole or a LAN address is never probed and never fails", () => {
  const table = [
    ["0.0.0.0", "private"], // blocking resolvers (Pi-hole style)
    ["127.0.0.1", "private"],
    ["10.1.2.3", "private"],
    ["172.16.0.1", "private"],
    ["172.31.255.255", "private"],
    ["192.168.1.1", "private"],
    ["169.254.10.10", "private"],
    ["100.64.0.1", "private"],
    ["224.0.0.1", "private"],
    ["255.255.255.255", "private"],
    ["::", "private"],
    ["::1", "private"],
    ["fd12:3456::1", "private"],
    ["fe80::1", "private"],
    ["ff02::1", "private"],
    ["::ffff:192.168.1.1", "private"],
    ["2001:db8::1", "private"],
    ["8.8.8.8", "public"],
    ["172.32.0.1", "public"],
    ["100.128.0.1", "public"],
    ["140.82.112.3", "public"],
    ["2606:4700::6810:84e5", "public"],
    ["::ffff:140.82.112.3", "public"],
  ];
  const r = lines(
    ["site-address"],
    table.map((t) => t[0]),
  );
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(
    r.out.map((x, i) => [table[i][0], x]),
    table,
  );
});

test("the real build has none of the site-check test commands", () => {
  for (const args of [
    ["site-hosts"],
    ["site-classify"],
    ["site-address"],
    ["site-probe", "127.0.0.1:1"],
  ]) {
    const r = lines(args, ["https://github.com"], realExe);
    assert.equal(r.code, 2, args[0]);
  }
  const r = spawnSync(realExe, ["site-probe", "127.0.0.1:1"], {
    env: { ...process.env, PLUGPASS_PROBE_LOCAL: "1" },
    timeout: 60000,
  });
  assert.equal(r.status, 2);
});
