"use strict";
/* Finds Playwright and a Chromium without installing anything.
 *
 *   LUCI_RS_PLAYWRIGHT      directory of the `playwright` or `playwright-core` package
 *   LUCI_RS_CHROMIUM        a Chromium, Chrome or chrome-headless-shell program
 *   LUCI_RS_REQUIRE_BROWSER "1": a missing browser is an error, not a skip
 *   LUCI_RS_NO_BROWSER      "1": none is looked for (`run.js --no-browser`)
 *
 * Without the variables the usual places are searched. */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function tryRequire(id) {
  try {
    const m = require(id);
    return m && m.chromium ? m : null;
  } catch (_) {
    return null;
  }
}

function findPlaywright() {
  if (process.env.LUCI_RS_PLAYWRIGHT) return tryRequire(path.resolve(process.env.LUCI_RS_PLAYWRIGHT));
  const roots = [
    null, // node's own search: node_modules above this file, NODE_PATH
    path.join(os.homedir(), ".local/share/playwright/node_modules"),
    path.join(path.dirname(process.execPath), "../lib/node_modules"),
    "/usr/lib/node_modules",
    "/usr/local/lib/node_modules",
  ];
  for (const root of roots) {
    for (const name of ["playwright", "playwright-core", "@playwright/test"]) {
      const hit = tryRequire(root ? path.join(root, name) : name);
      if (hit) return hit;
    }
  }
  return null;
}

const isFile = (file) => Boolean(file) && fs.existsSync(file) && fs.statSync(file).isFile();

function findChromium(playwright) {
  if (process.env.LUCI_RS_CHROMIUM) return isFile(process.env.LUCI_RS_CHROMIUM) ? process.env.LUCI_RS_CHROMIUM : null;
  try {
    const own = playwright.chromium.executablePath();
    if (isFile(own)) return own;
  } catch (_) {
    /* playwright-core without a downloaded browser */
  }
  // A browser another Playwright version downloaded: the newest one.
  const cache = process.env.PLAYWRIGHT_BROWSERS_PATH || path.join(os.homedir(), ".cache/ms-playwright");
  const builds = fs.existsSync(cache) ? fs.readdirSync(cache) : [];
  const number = (dir) => Number(dir.split("-").pop());
  for (const prefix of ["chromium-", "chromium_headless_shell-"]) {
    for (const dir of builds.filter((d) => d.startsWith(prefix)).sort((a, b) => number(b) - number(a))) {
      for (const sub of fs.readdirSync(path.join(cache, dir))) {
        for (const exe of ["chrome", "headless_shell", "chrome-headless-shell"]) {
          const file = path.join(cache, dir, sub, exe);
          if (isFile(file)) return file;
        }
      }
    }
  }
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    for (const exe of ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]) {
      if (isFile(path.join(dir, exe))) return path.join(dir, exe);
    }
  }
  return null;
}

const off = process.env.LUCI_RS_NO_BROWSER === "1";
const playwright = off ? null : findPlaywright();
const executablePath = playwright && findChromium(playwright);

/** Why browser tests cannot run here, or "" when they can. */
const unavailable = off
  ? "switched off"
  : !playwright
    ? "Playwright was not found; set LUCI_RS_PLAYWRIGHT to the directory of the playwright package"
    : !executablePath
      ? "no Chromium was found; set LUCI_RS_CHROMIUM to the program"
      : "";

if (unavailable && process.env.LUCI_RS_REQUIRE_BROWSER === "1") throw new Error(unavailable);

let running = null;
/** The one browser of this test file, started by the first test that needs it. */
function browser() {
  if (!running) running = playwright.chromium.launch({ executablePath, args: ["--disable-gpu"] });
  return running;
}
async function closeBrowser() {
  if (running) await (await running).close();
  running = null;
}

module.exports = { browser, closeBrowser, executablePath, unavailable };
