/**
 * luci-rs: the document behind an address of stock LuCI.
 *
 * A LuCI page that sends its own frame to another page
 * (`location.href = L.url("admin/...")`, a relative address) ends up here:
 * the gateway answers "/cgi-bin/luci/...", addresses below "/sandbox/app/"
 * that are no page, and "/" inside a frame with this stub. Inside the page
 * frame it asks the shell to open that page. Opened directly (a bookmark of
 * stock LuCI) it goes to the same page of this interface.
 */
(() => {
  "use strict";

  const path = window.location.pathname;
  const luci = /^\/cgi-bin\/luci(?:\/(.*))?$/.exec(path);
  const relative = /^\/sandbox\/app\/(.+)$/.exec(path);
  // The start page: LuCI goes there after a restart of the device
  // (`ui.awaitReconnect()`).
  const home = path === "/";
  if (window.parent !== window) {
    const msg = luci || home
      ? { type: "nav.request", route: (luci && luci[1]) || "" }
      : { type: "nav.request", relative: relative ? relative[1] : "" };
    window.parent.postMessage(msg, "*");
  } else {
    const route = luci ? (luci[1] || "").replace(/^\/+|\/+$/g, "") : "";
    window.location.replace(route ? `/#/${route}` : "/");
  }
})();
