// DEVELOPMENT ONLY: serves PlugPass's local test pages on two loopback ports (two origins, for the
// frame cases):
//   node tools/serve-test-pages.mjs        http://localhost:8411/ and http://127.0.0.1:8412/
// Only tools/test-pages/ and extension/ are served, read-only, to this PC only (127.0.0.1).
// With ?harness in a page's URL, a fake extension (tools/test-pages/fake-chrome.js, fake logins, no
// helper app, no drive) is loaded into the page, so the icon, list and fill can be tried without
// installing anything.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const ALLOWED = [join(root, "tools", "test-pages") + sep, join(root, "extension") + sep];
const TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
};
const PORTS = [8411, 8412];
const HARNESS = [
    "/tools/test-pages/fake-chrome.js",
    "/extension/src/detect.js",
    "/extension/src/logins.js",
    "/extension/src/save.js",
]
    .map((src) => `<script src="${src}"></script>`)
    .join("");
const PICKER_HARNESS = `<script src="/tools/test-pages/fake-chrome.js"></script>`;
const PICKER_SCRIPT = `<script src="src/picker.js">`;

async function handle(req, res, port) {
    // Only this PC's own names for the server (no DNS-rebinding tricks).
    if (![`127.0.0.1:${port}`, `localhost:${port}`].includes(req.headers.host)) {
        res.writeHead(421).end("Wrong host");
        return;
    }
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname === "/" ? "/tools/test-pages/index.html" : url.pathname;
    const file = normalize(join(root, decodeURIComponent(path)));
    if (req.method !== "GET" || !ALLOWED.some((dir) => file.startsWith(dir))) {
        res.writeHead(404).end("Not found");
        return;
    }
    let body;
    try {
        body = await readFile(file);
    } catch {
        res.writeHead(404).end("Not found");
        return;
    }
    if (extname(file) === ".html" && url.searchParams.has("harness")) {
        const html = body.toString("utf8");
        body = file.endsWith(`${sep}picker.html`)
            ? html.replace(PICKER_SCRIPT, `${PICKER_HARNESS}${PICKER_SCRIPT}`)
            : html.replace("</body>", `${HARNESS}</body>`);
    }
    res.writeHead(200, {
        "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
        "Cache-Control": "no-store",
    });
    res.end(body);
}

for (const port of PORTS) {
    createServer((req, res) => {
        handle(req, res, port).catch(() => res.writeHead(500).end());
    }).listen(port, "127.0.0.1", () => console.log(`Test pages: http://127.0.0.1:${port}/`));
}
