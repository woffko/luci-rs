#!/usr/bin/env node
"use strict";
/* Runs the tests of the frontend: node frontend/tests/run.js [name ...]
 *
 * A name picks files: `run.js bridge` runs bridge.test.js (or .mjs).
 * --no-browser leaves out the tests that need one; other arguments that start
 * with "--" go to node, for example --test-name-pattern=Escape or --test-only.
 * (`node --test frontend/tests/` does not work: node takes a directory for a
 * module.) Needs nothing but node 20 or later; without Playwright and a
 * Chromium the browser tests are skipped, see lib/browser.js. */

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const NO_BROWSER = "--no-browser";
const TEST_FILE = /\.test\.m?js$/;

const args = process.argv.slice(2);
if (args.includes(NO_BROWSER)) process.env.LUCI_RS_NO_BROWSER = "1";
const flags = args.filter((a) => a.startsWith("--") && a !== NO_BROWSER);
const names = args.filter((a) => !a.startsWith("--")).map((n) => path.basename(n).replace(TEST_FILE, ""));
const files = fs
  .readdirSync(__dirname)
  .filter((f) => TEST_FILE.test(f) && (!names.length || names.includes(f.replace(TEST_FILE, ""))))
  .map((f) => path.join(__dirname, f));
if (!files.length) {
  console.error(`no test file named ${names.join(", ")}`);
  process.exit(2);
}
const { unavailable } = require("./lib/browser");
if (unavailable) console.error(`Browser tests are skipped: ${unavailable}`);
const run = spawnSync(process.execPath, ["--test", ...flags, ...files], { stdio: "inherit" });
process.exit(run.status === null ? 1 : run.status);
