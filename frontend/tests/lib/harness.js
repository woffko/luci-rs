"use strict";
/* Browser tests of the shell and of the page frame against the mock gateway.
 *
 *   const { browserTest, assert, reply, PHONE } = require("./lib/harness");
 *   browserTest("what is tested", { viewport: PHONE }, async (h) => { ... });
 *
 * Each test gets a mock gateway, a browser profile and a page of its own. */

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { after, test } = require("node:test");
const { browser, closeBrowser, unavailable } = require("./browser");
const { COOKIE, reply, startGateway } = require("./gateway");
const { luciResources } = require("./luci-feed");

const DESKTOP = { width: 1280, height: 900 };
const TABLET = { width: 800, height: 1100 };
const PHONE = { width: 390, height: 844 };

/** The time "Confirm" of a dialog stays disabled (`CONFIRM_ARM_MS`), rounded up. */
const DIALOG_ARM_MS = 1500;
const DEFAULT_TIMEOUT = 5000;

// The browser reports every answer above 399 this way; the tests script many.
const EXPECTED_NOISE = [/^Failed to load resource: the server responded with a status of/, /^Failed to load resource: net::ERR_EMPTY_RESPONSE/];

// Time is measured with performance.now(): the wall clock of a virtual machine
// may jump.
/** Repeats `probe` until it gives a true value and returns that value. */
async function until(probe, what, timeout = DEFAULT_TIMEOUT) {
  const end = performance.now() + timeout;
  let last;
  for (;;) {
    try {
      const v = await probe();
      if (v) return v;
      last = undefined;
    } catch (err) {
      last = err;
    }
    if (performance.now() > end) throw new Error(`not within ${timeout} ms: ${what}${last ? ` (${last.message})` : ""}`);
    await sleep(25);
  }
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

class Harness {
  constructor(gw, context, page) {
    page.setDefaultTimeout(DEFAULT_TIMEOUT);
    this.gw = gw;
    this.context = context;
    this.page = page;
    /** Uncaught errors and policy violations; not empty at the end = failure. */
    this.problems = [];
    this.allowed = [];
    page.on("pageerror", (err) => this.problems.push(`uncaught: ${err.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error") this.problems.push(`console: ${msg.text()}`);
    });
    page.on("dialog", (d) => d.dismiss().catch(() => {}));
  }

  /** Errors that this test provokes on purpose. */
  allow(...patterns) {
    this.allowed.push(...patterns);
  }

  unexpected() {
    const ok = EXPECTED_NOISE.concat(this.allowed);
    return this.problems.filter((p) => !ok.some((re) => re.test(p.replace(/^(uncaught|console): /, ""))));
  }

  // ---- start -------------------------------------------------------------

  /** Loads the shell without a session: the log-in form. */
  async openLogin(address = "/") {
    await this.page.goto(this.gw.url + address);
    await this.page.waitForSelector("#login-view:not(.hidden)", { timeout: DEFAULT_TIMEOUT });
  }

  /** Fills in the log-in form and waits for the shell. */
  async login({ username = this.gw.state.username, password = this.gw.state.password } = {}) {
    await this.page.fill("#login-user", username);
    await this.page.fill("#login-pass", password);
    await this.page.click("#login-submit");
    await this.page.waitForSelector("#app-shell:not(.hidden)", { timeout: DEFAULT_TIMEOUT });
  }

  /** The usual start: a session that exists already, the shell and the page of
   * `route` (default: the Dashboard). Returns the page frame, or null when the
   * route is a page of the shell itself. */
  async start(route) {
    const s = this.gw.openSession();
    await this.context.addCookies([{ name: COOKIE, value: s.cookie, url: this.gw.url, httpOnly: true, sameSite: "Strict" }]);
    await this.page.goto(`${this.gw.url}/${route ? `#/${route}` : ""}`);
    await this.page.waitForSelector("#app-shell:not(.hidden)", { timeout: DEFAULT_TIMEOUT });
    return this.current();
  }

  // ---- pages -------------------------------------------------------------

  /** Opens a route through the address bar and waits for its page. */
  async open(route) {
    const before = await this.mount();
    await this.page.evaluate((r) => {
      window.location.hash = `#/${r}`;
    }, route);
    await until(async () => (await this.mount()) !== before, `the page of ${route} is mounted`);
    return this.current();
  }

  /** Lets the page load its own document again, as `location.reload()` in many
   * stock pages does. Returns the frame of the page that is up afterwards. */
  async reloadFrame(frame, how = "location.reload()") {
    await frame.evaluate(`window.__leaving = true; setTimeout(() => { ${how} }, 0);`);
    return until(async () => {
      const now = await this.current();
      return now && !(await now.evaluate(() => window.__leaving)) ? now : null;
    }, "the page has loaded again");
  }

  // What is mounted now, as text: the address of the frame (it holds the
  // nonce, so every mount differs) or the marker of a page of the shell.
  mount() {
    return this.page.evaluate(() => {
      const f = document.getElementById("sandbox-frame");
      return f && !f.classList.contains("hidden") ? f.src : `shell:${window.location.hash}`;
    });
  }

  /** The page frame once its document has rendered, or null for a page of the
   * shell. */
  async current() {
    const src = await this.mount();
    if (src.startsWith("shell:")) return null;
    return until(async () => {
      const el = await this.page.$("#sandbox-frame");
      const frame = el && (await el.contentFrame());
      if (!frame || !frame.url().includes("/sandbox/app/")) return null;
      const done = await frame.evaluate(() => {
        const view = document.getElementById("view");
        return document.readyState === "complete" && (!view || !/^Loading .*…$/.test(view.textContent.trim()));
      });
      if (!done) return null;
      // A frame just painted: a click before that goes to the shell.
      await frame.evaluate(() => new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok))));
      return frame;
    }, "the page frame has rendered", 10000);
  }

  /** Sends a bridge message from the page, over its own port to the shell, and
   * returns the shell's reply. `reply: false` does not wait for one. (A page
   * of a source tree from before the port sends it to the window.) */
  bridge(frame, message, { reply: wait = true, timeout = DEFAULT_TIMEOUT } = {}) {
    return frame.evaluate(
      ({ message: m, wait: w, timeout: t }) =>
        new Promise((resolve, reject) => {
          const port = window.__port;
          const nonce = new URLSearchParams(window.location.search).get("nonce");
          const id = `test-${Math.random().toString(36).slice(2)}`;
          if (w) {
            const from = port || window;
            const timer = setTimeout(() => reject(new Error(`no reply to ${m.type} within ${t} ms`)), t);
            from.addEventListener("message", function onReply(ev) {
              if (!ev.data || ev.data.id !== id) return;
              from.removeEventListener("message", onReply);
              clearTimeout(timer);
              const data = { ...ev.data };
              if (data.buffer instanceof ArrayBuffer) data.buffer = Array.from(new Uint8Array(data.buffer));
              resolve(data);
            });
          }
          if (port) port.postMessage({ id, ...m });
          else window.parent.postMessage({ nonce, id, ...m }, "*");
          if (!w) resolve(undefined);
        }),
      { message, wait, timeout }
    );
  }

  /** Puts markup into the page of the frame, for tests of the styles. */
  setView(frame, markup) {
    return frame.evaluate((text) => {
      document.getElementById("view").innerHTML = text;
    }, markup);
  }

  // ---- what the operator sees ---------------------------------------------

  /** Waits for the confirmation dialog of the shell. */
  async dialog(timeout = DEFAULT_TIMEOUT) {
    const page = this.page;
    await page.waitForSelector("#confirm-backdrop:not(.hidden)", { timeout });
    const read = (id) => page.textContent(id);
    return {
      title: await read("#confirm-title"),
      message: await read("#confirm-message"),
      detail: await read("#confirm-detail"),
      async accept() {
        await page.waitForSelector("#confirm-ok:enabled", { timeout: DIALOG_ARM_MS });
        await page.click("#confirm-ok");
      },
      cancel: () => page.click("#confirm-cancel"),
    };
  }

  /** True when no dialog comes up within `ms`. */
  async noDialog(ms = 700) {
    try {
      await this.page.waitForSelector("#confirm-backdrop:not(.hidden)", { timeout: ms });
      return false;
    } catch (_) {
      return true;
    }
  }

  /** Text of the yellow banner below the top bar, or null. */
  banner() {
    return this.page.evaluate(() => {
      const b = document.getElementById("policy-banner");
      return b.classList.contains("hidden") ? null : b.textContent;
    });
  }

  /** Addresses the shell opened in a new tab (`window.open` is recorded). */
  opened() {
    return this.page.evaluate(() => window.__opened);
  }

  /** Whether an element of the shell (or of `where`, a frame) is laid out. */
  visible(selector, where = this.page) {
    return where.isVisible(selector);
  }

  /** Position and size of the first match: { left, top, right, bottom, width,
   * height }, or null when it is not laid out. */
  box(selector, where = this.page) {
    return where.evaluate((sel) => {
      const el = document.querySelector(sel);
      const r = el && el.getBoundingClientRect();
      if (!r || (!r.width && !r.height)) return null;
      return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
    }, selector);
  }

  /** Whether `selector` is what a click in its middle would hit. */
  onTop(selector) {
    return this.page.evaluate((sel) => {
      const el = document.querySelector(sel);
      const r = el.getBoundingClientRect();
      const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      return Boolean(hit && (hit === el || el.contains(hit)));
    }, selector);
  }

  /** Moves the mouse into the page area and waits until a list of the classic
   * bar that followed it has closed. While a list is open, `#nav-catcher` lies
   * over everything else and takes the clicks. */
  async mouseAway() {
    const { width, height } = this.page.viewportSize();
    const list = await this.box("#nav-tree .nav-section.open .nav-children");
    let x = Math.floor(width / 2);
    if (list && x > list.left - 10 && x < list.right + 10) x = list.right + 30 < width ? list.right + 30 : list.left - 30;
    await this.page.mouse.move(x, height - 20);
    await until(() => this.page.evaluate(() => !document.querySelector("#nav-tree .nav-section.open")), "the lists are closed");
  }

  until(probe, what, timeout) {
    return until(probe, what, timeout);
  }
}

/** Defines a test that needs a browser.
 *
 * Options: `gateway` (options of `startGateway()`), `viewport` (default
 * DESKTOP), `touch` (default: for a viewport up to 860 px), `timeout` (30 s),
 * `context` (more options of Playwright's `newContext()`), `luci` (true: the
 * pages run on the real LuCI runtime of LUCI_RS_LUCI_FEED; skipped without
 * it), `todo`, `skip`. */
function browserTest(name, options, fn) {
  if (typeof options === "function") return browserTest(name, {}, options);
  const { gateway = {}, viewport = DESKTOP, touch = viewport.width <= 860, timeout = 30000, context = {}, luci = false, ...rest } = options;
  const resources = luci ? luciResources() : null;
  const skip = unavailable || (luci && !resources && "set LUCI_RS_LUCI_FEED to a checkout of the LuCI feed") || rest.skip;
  return test(name, { ...rest, skip, timeout }, async (t) => {
    const gw = await startGateway(resources ? { resources, ...gateway } : gateway);
    const ctx = await (await browser()).newContext({ viewport, hasTouch: touch, isMobile: touch, ...context });
    let h = null;
    try {
      await ctx.addInitScript(() => {
        if (window !== window.top) {
          // For `bridge()`: the first channel a page document makes is the
          // one of shim.js.
          window.MessageChannel = class extends window.MessageChannel {
            constructor() {
              super();
              if (!window.__port) window.__port = this.port1;
            }
          };
          return;
        }
        window.__opened = [];
        window.open = (url) => {
          window.__opened.push(String(url));
          return null;
        };
      });
      h = new Harness(gw, ctx, await ctx.newPage());
      await fn(h, t);
      assert.deepEqual(gw.errors.map(String), [], "errors of the mock gateway");
      assert.deepEqual(h.unexpected(), [], "errors in the browser");
    } catch (err) {
      await artifact(h, name);
      throw err;
    } finally {
      await ctx.close();
      await gw.close();
    }
  });
}

// With LUCI_RS_TEST_ARTIFACTS=<directory> a failed test leaves a picture and
// the request log there.
async function artifact(h, name) {
  const dir = process.env.LUCI_RS_TEST_ARTIFACTS;
  if (!dir || !h) return;
  const base = path.join(dir, name.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 80));
  try {
    fs.mkdirSync(dir, { recursive: true });
    await h.page.screenshot({ path: `${base}.png` });
    const lines = h.gw.requests.map((r) => `${r.status} ${r.method} ${r.path}${r.search} ${r.body.slice(0, 400)}`);
    fs.writeFileSync(`${base}.log`, `${lines.join("\n")}\n\n${h.problems.join("\n")}\n`);
  } catch (_) {
    /* the page may be gone; the test has failed anyway */
  }
}

after(closeBrowser);

module.exports = { DESKTOP, PHONE, TABLET, assert, browserTest, reply, sleep, test, until };
