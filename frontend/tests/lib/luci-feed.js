"use strict";
/* Real LuCI files for tests that need the stock runtime (ui.js, form.js, real
 * views). They are not part of this repository: LUCI_RS_LUCI_FEED names a
 * checkout of https://github.com/openwrt/luci (for example feeds/luci of an
 * OpenWrt tree). */

const fs = require("node:fs");
const path = require("node:path");

/** The `/luci-static/resources` directories of the feed, or null. */
function luciResources() {
  const feed = process.env.LUCI_RS_LUCI_FEED;
  if (!feed) return null;
  const out = [];
  for (const group of ["modules", "applications", "protocols"]) {
    const dir = path.join(feed, group);
    for (const name of fs.existsSync(dir) ? fs.readdirSync(dir).sort() : []) {
      const res = path.join(dir, name, "htdocs/luci-static/resources");
      if (fs.existsSync(res)) out.push(res);
    }
  }
  if (!out.some((dir) => fs.existsSync(path.join(dir, "luci.js")))) {
    throw new Error(`LUCI_RS_LUCI_FEED=${feed}: no modules/luci-base/htdocs/luci-static/resources/luci.js there`);
  }
  return out;
}

module.exports = { luciResources };
