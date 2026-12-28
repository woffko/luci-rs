# Tests of the frontend

    node frontend/tests/run.js                 # everything that can run here
    node frontend/tests/run.js --no-browser    # what needs only node (CI)
    node frontend/tests/run.js shell-smoke     # one file
    node frontend/tests/run.js --test-name-pattern=phone

Node 20 or later, no packages to install. The OpenWrt package does not need
any of this.

There are two ways to test, side by side. A file `<name>.test.js` uses one of them:

| | runs | good for |
|---|---|---|
| `lib/harness.js` | the real shell and page frame in Chromium, against the mock gateway of `lib/gateway.js` | anything with a page, a style, a click, a browser rule |
| `lib/shell-vm.js` | `shell.js` in a stand-in for a window | the logic of the shell; fast, and runs in CI |

`assets.test.js` is neither: it compiles the `build.rs` of the gateway with
`rustc` and compares the scripts that go into the package with the sources.

The head of each file describes its use. What the gateway serves (documents,
policies, which addresses it refuses) is read from the Rust sources by
`lib/source.js`; when such a text moves, the run stops and names it.

## The browser

Playwright and a Chromium are used when they are found; otherwise the browser
tests are skipped and say so.

| variable | |
|---|---|
| `LUCI_RS_PLAYWRIGHT` | directory of the `playwright` or `playwright-core` package |
| `LUCI_RS_CHROMIUM` | the browser program |
| `LUCI_RS_REQUIRE_BROWSER=1` | a missing browser is an error |
| `LUCI_RS_TEST_ARTIFACTS=<dir>` | a failed test leaves a picture and the request log there |
| `LUCI_RS_LUCI_FEED=<feeds/luci>` | a checkout of the LuCI feed, for the tests on the real `ui.js` and `form.js` |

## A test for a fixed defect

It has to fail on the code before the fix. `LUCI_RS_ROOT` names the tree under
test:

    mkdir /tmp/old && git archive <commit> | tar x -C /tmp/old
    LUCI_RS_ROOT=/tmp/old node frontend/tests/run.js <name>
