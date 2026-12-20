// Real browser layout check for GPT. No HTTP server, page automation plugin,
// npm dependency, node access or credentials inside the test document.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawnSync } = require("node:child_process");

function measureLayout(doc) {
  const selector = (s) => doc.querySelector(s);
  const viewport = doc.documentElement.clientWidth;
  const main = selector(".main");
  const rect = main.getBoundingClientRect();
  const side = selector(".sidebar").getBoundingClientRect();
  const style = doc.defaultView.getComputedStyle(main);
  const tenant = doc.documentElement.classList.contains("tenant");
  const active = selector(tenant ? "#planner" : ".view.active");
  const problems = [];
  if (doc.documentElement.scrollWidth > viewport + 1) problems.push("page-scroll");
  const inline = doc.defaultView.getComputedStyle(selector(".shell")).flexDirection === "row";
  if (Math.abs(rect.right - viewport) > 1 || Math.abs(rect.left - (inline ? side.right : 0)) > 1)
    problems.push("main-gap");
  const inner = rect.width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
  if (!active || Math.abs(active.getBoundingClientRect().width - inner) > 1) problems.push("workspace-width");
  const rows = ".metric-grid,.content-grid,.settings-grid,.monitor-layout,#planner";
  for (const row of doc.querySelectorAll(rows)) {
    if (!row.getClientRects().length) continue;
    const edge = row.getBoundingClientRect().right;
    const panels = Array.from(row.querySelectorAll(".panel, .metric-card"))
      .filter(el => el.getClientRects().length);
    if (!panels.length || Math.abs(edge - Math.max(...panels.map(el => el.getBoundingClientRect().right))) > 1)
      problems.push("panel-gap");
  }
  for (const el of doc.querySelectorAll(".panel,.metric-card,.nav-item,button,input,select,textarea,.picker,.nav-item span:last-child")) {
    if (!el.getClientRects().length) continue;
    const box = el.getBoundingClientRect();
    if (box.left < -1 || box.right > viewport + 1 || box.width < 1)
      problems.push("bounds-" + (el.id || el.className || el.tagName));
    if (el.matches(".panel,.metric-card,button") && el.scrollWidth > el.clientWidth + 1)
      problems.push("overflow-" + (el.id || el.className));
    if (el.matches(".nav-item span:last-child") && parseFloat(doc.defaultView.getComputedStyle(el).fontSize) < 12)
      problems.push("hidden-label");
  }
  const visibleNav = [...doc.querySelectorAll(".nav-item")].filter(el => el.getClientRects().length);
  if (visibleNav.length !== (tenant ? 0 : 8)) problems.push("navigation");
  if (!tenant && selector('[aria-current="page"]')?.dataset.view !== active.id.slice(5))
    problems.push("active-nav");
  return { viewport, main: Math.round(rect.width), problems: [...new Set(problems)] };
}

function checkViews(frame) {
  const doc = frame.contentDocument;
  const get = (id) => doc.getElementById(id);
  const select = (id, value) => {
    get(id).value = value;
    get(id).dispatchEvent(new frame.contentWindow.Event("change", { bubbles: true }));
  };
  if (get("workspace-picker").hidden || !get("node-toggle").disabled) throw Error("expected browser preview");
  const sizes = [[390, 844], [640, 400], [800, 480], [1024, 600], [1280, 720],
    [1600, 900], [1920, 1080], [2560, 1440], [3440, 1440], [3840, 2160], [5120, 1440]];
  const rows = [];
  let failures = 0;
  let checked = 0;
  for (const [width, height] of sizes) {
    frame.width = width;
    frame.height = height;
    frame.getBoundingClientRect();
    const probe = (locale, view) => {
      const result = measureLayout(doc);
      if (frame.contentWindow.innerWidth !== width || frame.contentWindow.innerHeight !== height)
        result.problems.push("frame-size");
      if (doc.documentElement.lang !== locale) result.problems.push("locale");
      const expected = get(view === "tenant" ? "planner" : "view-" + view);
      if (!expected?.getClientRects().length) result.problems.push("inactive-view");
      if (result.problems.length) failures++;
      checked++;
      rows.push([width + "x" + height, locale, view, "client=" + result.viewport, "main=" + result.main,
        result.problems.join(",") || "OK"].join(" "));
    };
    for (const locale of ["ru", "en"]) {
      select("locale", locale);
      select("workspace", "host");
      for (const button of doc.querySelectorAll(".nav-item[data-view]")) {
        button.click();
        // Exercise wrapping even when preview has no hardware or peer data.
        for (const id of ["cpu-foot", "gpu-value", "resource-model", "resource-gpu",
          "volume-list", "policy-peer-status", "node-logs"]) get(id).textContent = "W".repeat(150);
        probe(locale, button.dataset.view);
      }
      select("workspace", "tenant");
      probe(locale, "tenant");
    }
  }
  if (checked !== 18 * sizes.length) throw Error("incomplete layout matrix");
  return { failures, rows };
}

function documentForBrowser() {
  const read = file => fs.readFileSync(path.join(__dirname, "../ui", file), "utf8");
  // Embed the actual local assets so srcdoc needs neither file access flags
  // nor a local server. The child has no Tauri bridge.
  const source = read("index.html")
    .replace('<link rel="stylesheet" href="styles.css">', () => "<style>" + read("styles.css") + "</style>")
    .replace(/<script src="([a-z]+\.js)"><\/script>/g, (_, file) => "<script>" + read(file) + "</script>");
  const escaped = source.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;");
  return '<!doctype html><meta charset="utf-8"><title>DecentralHost layout</title>' +
    '<pre id="report"></pre><iframe id="preview" style="border:0" srcdoc="' + escaped + '"></iframe>' +
    '<script>' + measureLayout.toString() + "\n" + checkViews.toString() + '\n' +
    'window.addEventListener("load", () => {' +
    'const report = document.getElementById("report");' +
    'try { const result = checkViews(document.getElementById("preview"));' +
    'report.dataset.status = result.failures ? "FAIL" : "PASS";' +
    'report.textContent = result.rows.join("\\n"); }' +
    'catch { report.dataset.status = "FAIL"; report.textContent = "Incomplete preview"; }' +
    '});</script>';
}

function main() {
  const { pathToFileURL } = require("node:url");
  const browser = process.argv[2];
  if (!browser || !path.isAbsolute(browser) || !fs.statSync(browser).isFile())
    throw Error("Pass the absolute path to the Chromium, Edge or Chrome executable");
  const parent = fs.realpathSync(os.tmpdir());
  const tmp = fs.mkdtempSync(path.join(parent, "dh-layout-"));
  try {
    const html = path.join(tmp, "layout.html");
    fs.writeFileSync(html, documentForBrowser(), { flag: "wx" });
    const result = spawnSync(browser, ["--headless", "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--disable-extensions", "--disable-sync",
      "--user-data-dir=" + path.join(tmp, "profile"), "--dump-dom", pathToFileURL(html).href],
      { windowsHide: true, timeout: 90000, maxBuffer: 4 * 1024 * 1024, encoding: "utf8" });
    const report = result.stdout?.match(/<pre id="report" data-status="(PASS|FAIL)">([^<]*)<\/pre>/);
    if (result.error || result.status !== 0 || !report)
      throw Error("Browser did not return a layout report");
    console.log(report[2]);
    console.log(report[1], "browser preview only");
    if (report[1] !== "PASS") process.exitCode = 1;
  } finally {
    const resolved = fs.realpathSync(tmp);
    if (resolved !== tmp || path.dirname(resolved) !== parent || !path.basename(resolved).startsWith("dh-layout-"))
      throw Error("Unexpected temporary profile path");
    fs.rmSync(resolved, { recursive: true, maxRetries: 5, retryDelay: 200 });
  }
}

if (require.main === module) main();
module.exports = { documentForBrowser, measureLayout };
