// Points #login-frame at plain.html on the OTHER test port (another origin), keeping ?harness.
(() => {
  const other = location.port === "8411" ? "http://127.0.0.1:8412" : "http://localhost:8411";
  const harness = location.search.includes("harness") ? "?harness" : "";
  document.getElementById("login-frame").src = `${other}/tools/test-pages/plain.html${harness}`;
})();
