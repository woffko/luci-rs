# Translating luci-rs

The texts of `luci-rs` itself come in one package per language, `luci-i18n-luci-rs-<lang>`. LuCI supplies translations for its pages and menu entries. Install `luci-i18n-luci-rs-<lang>`, `luci-i18n-base-<lang>` and the matching language packs for the applications in use, such as `luci-i18n-firewall-<lang>`, `luci-i18n-openvpn-<lang>` and `luci-i18n-commands-<lang>`. For example, a Russian installation with the firewall page uses `luci-i18n-luci-rs-ru`, `luci-i18n-base-ru` and `luci-i18n-firewall-ru`. Without a language package the interface is in English; with that of LuCI alone, the texts of `luci-rs` stay English.

Choose **System → System → Language and Style → Language** in LuCI. Both interfaces read `luci.main.lang`. The automatic setting follows the browser. An explicit choice without an installed LuCI catalog falls back to English. Signing in again or reloading the shell triggers a check for newly installed packs, also for the first one: the package owns the directories of the packs, so the jail of the gateway always has them. No restart is needed.

| Language | PO directory | UCI value | Package and LMO suffix |
| --- | --- | --- | --- |
| Russian | ru | ru | ru |
| Ukrainian | uk | uk | uk |
| German | de | de | de |
| French | fr | fr | fr |
| Spanish | es | es | es |
| Italian | it | it | it |
| Polish | pl | pl | pl |
| Brazilian Portuguese | pt_BR | pt_br | pt-br |
| Simplified Chinese | zh_Hans | zh_cn | zh-cn |

## Change a translation

Edit the `msgstr` in `openwrt/luci-rs/po/<code>/luci-rs.po`. Keep the English `msgid`, any `msgctxt` and every placeholder. Use the terminology and form of address in `modules/luci-base/po/<code>/base.po` in the LuCI feed. LuCI translations take precedence where both catalogs have the same key. Missing menu titles belong in the relevant LuCI application catalog.

Each initial catalog is machine-assisted and needs native review. Review confirmations against their English source, especially the target port, the effect on other services and the conditions for rollback. Leave commands, file names, configuration keys, product names, log output and JSON details intact.

## Change a source message

1. In `frontend/shell/shell.js` or `frontend/sandbox/shim.js`, use a complete quoted literal in `_()`. Use a context for ambiguous labels, for example `_("Apply", "button")`. Put variable values outside the lookup, as in `format(_("Command %s"), name)`.
2. Use `format(N_(count, "%d item", "%d items", "list"), count)` for a count. Translate all indexed forms in the order specified by the PO header. To change word order, number the arguments, for example `%2$d` and `%1$s`. Use `%%` for a literal percent in formatted text.
3. In `frontend/shell/index.html`, put `data-i18n` on a text-only element. For an attribute use `data-i18n-title`, `data-i18n-placeholder` or `data-i18n-aria-label`. Keep the English fallback in the document. Use `data-i18n-context` when needed.
4. Keep server errors in English on the wire. Add the exact constant to `tools/i18n/messages.json` and translate it at display time. Compare protocol errors and confirmation identities in their original form. Mark built-in labels in the Rust menu and search sources with a trailing `// i18n` on the line with the literal.
5. Run the following commands at the repository root with Node 20 or newer. No npm install is needed.

```sh
node tools/i18n extract
node tools/i18n merge
# Fill in the new or changed entries in each PO file.
node tools/i18n check
```

Commit the template, catalogs and sources together. Extraction records line numbers. Run it again when edits move a message. Merge preserves translations by context, source text and plural source. If a key changes, the new translation starts empty. The checker also flags unmarked visible literals in the shell and invalid forms or placeholders. It refuses what `po2lmo` would read in another way: bytes that are not UTF-8, escapes other than `\"` and `\\`, and fields out of order.

## Add a language

Use the directory spelling of LuCI's `base.po`. For example, to add Dutch, create one new catalog.

```sh
mkdir -p openwrt/luci-rs/po/nl
node tools/i18n merge
# Translate openwrt/luci-rs/po/nl/luci-rs.po.
node tools/i18n check
```

Add the language to `LUCI_RS_LANGUAGES` in `openwrt/luci-rs/Makefile`, for Dutch `nl:nl`: the directory, and after the colon the suffix of the package, which differs for a few (`LUCI_LC_ALIAS` in LuCI's `luci.mk`). The recipe cannot look for the directories, because a tarball is not unpacked yet when `make` reads it; `package.test.js` compares the two. It uses the host `po2lmo` from `luci-base`. An SDK therefore needs the luci feed besides the packages feed: `./scripts/feeds update packages luci && ./scripts/feeds install rust luci-base`. The packages install the results under `/usr/share/luci-rs/i18n/`. Only files in `/usr/lib/lua/luci/i18n/` advertise a language as installed.

The offline checker uses the LuCI plural headers in `tools/i18n/plurals.json`. Set `LUCI_FEED` to validate directly against the local feed. When updating the feed snapshot, run `node tools/i18n/plurals.js "$LUCI_FEED"` and review any changed rules before merging translations.

## Test locally

```sh
node tools/i18n check
node --test tools/i18n/*.test.js
node frontend/tests/run.js --no-browser
```

For tests against actual LuCI catalogs, use an existing checkout and the host compiler. For browser tests, point the harness at an existing Playwright and Chromium installation as described in [the frontend test guide](../frontend/tests/README.md).

```sh
export LUCI_FEED=/path/to/feeds/luci
export PO2LMO=/path/to/host/bin/po2lmo
export LUCI_RS_LUCI_FEED="$LUCI_FEED"
export LUCI_RS_REQUIRE_BROWSER=1
node tools/i18n check
node --test tools/i18n/*.test.js
LUCI_RS_SCREENSHOTS=target/screenshots node frontend/tests/run.js i18n i18n-vm
node frontend/tests/run.js
```

The browser harness runs against a local mock gateway. It exercises login failures and timeouts, the stock LuCI runtime, the menu, search, confirmations and both apply paths. A synthetic catalog expands labels by 40% at 390 and 1280 pixels. The optional screenshot directory receives login, menu and confirmation images for Russian and German.

## English fallback

A missing message displays its source text. Plugin manifests use the same lookup rules as the menu. A plugin that adds new labels can provide its own LuCI catalog. Server messages that already contain inserted values have no stable key. These include the following cases.

- Invalid host entries and listen addresses, pending changes to a named config, UCI commits and theme storage errors.
- Missing certificates for a specific ACME domain, TLS installation errors and failure to save the selected domain after installation.
- ACL groups and object or method denials, numeric ubus statuses, timeouts for named operations and resolved paths.
- File checks, backup inspection, upload staging, writes and commits, unsupported command syntax and missing programs.
- RPC batch limits, plugin connection or response errors and underlying operating system diagnostics.

Do not translate these by matching fragments. A future protocol change can supply a stable key and separate arguments.
