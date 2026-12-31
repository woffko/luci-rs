"use strict";
/* LuCI's own DHCP pages while Kea DHCP serves the network (shim.js, "Kea
 * DHCP"): which settings are inactive, that their stored values survive a
 * "Save", what the notices say, and that everything is back once Kea is off.
 * When the shell asks the device is in kea-shell.test.js. */
const { PHONE, assert, browserTest, sleep: pause } = require("./lib/harness");
const { KEA, keaMenu, router, served } = require("./lib/kea");
const { catalog } = require("./lib/source");

const DHCP = "admin/network/dhcp";
const INTERFACES = "admin/network/network";
const keaTest = (name, options, fn) =>
  browserTest(name, { luci: true, timeout: 60000, ...options, gateway: { menu: keaMenu(options.account), statusCards: ["40_dhcp.js"], ...options.gateway } }, fn);

/** The names of the inactive settings and tabs. A setting with tabs of its own
 * (the tags of dnsmasq) is inactive in each of them. */
const inactive = (frame, within = "body") =>
  frame.$$eval(`${within} .cbi-value[data-luci-rs-kea]`, (rows) => rows.map((row) => (row.inert || row.querySelector("[inert]") ? row.dataset.name : `${row.dataset.name} is not inert`)).sort());
const mutedTabs = (frame) => frame.$$eval(".cbi-tabmenu > li[data-luci-rs-kea]", (tabs) => tabs.map((li) => (li.inert ? "inert" : li.dataset.tab)));
const notes = (frame) => frame.$$eval(".luci-rs-kea", (list) => list.map((n) => n.querySelector("span").textContent));
const links = (frame) => frame.$$eval(".luci-rs-kea a", (list) => list.map((a) => a.getAttribute("href").replace("/cgi-bin/luci/", "")));

const TAGS = ["__settags__", "__tags__", "__tagsparent__", "__uc__", "__vc__"];
const DEVICE_WIDE = ["__pxe__", ...TAGS, "authoritative", "dhcp_boot", "dhcpleasemax", "leasefile", "logdhcp", "maindhcp", "quietdhcp", "readethers", "sequential_ip"];
const POOL = ["dhcp_option", "dhcp_option_force", "dhcpv4", "ipv6_only_preferred", "limit", "netmask", "start"];
const guestPool = (more) => ({ ".type": "dhcp", ".name": "guest", ".index": 9, interface: "guest", start: "10", limit: "20", ...more });
const DNS = "Until this is changed, the DNS of this router may not work.";
const REASON = "Settings that Kea has taken over are inactive here.";

async function openDhcp(h) {
  const frame = h.gw.requests.length ? await h.open(DHCP) : await h.start(DHCP);
  await frame.waitForSelector("#cbi-dhcp > .cbi-tabmenu", { timeout: 10000 });
  await settled(h);
  return frame;
}
const tab = (frame, name) => frame.click(`#cbi-dhcp > .cbi-tabmenu > li[data-tab="${name}"] > a`);
/** Opens the settings of an interface at "DHCP Server". */
async function openPool(h, name = "lan") {
  const open = await h.current().catch(() => null);
  const frame = open?.url().includes("network%2Finterfaces") ? open : h.gw.requests.length ? await h.open(INTERFACES) : await h.start(INTERFACES);
  await frame.click(`.cbi-section-table-row[data-section-id="${name}"] .cbi-button-edit`);
  await frame.click('#modal_overlay li[data-tab="dhcp"] > a', { timeout: 10000 });
  await settled(h);
  return frame;
}
/** The state of the device has come through. */
const settled = async (h) => {
  await h.gw.waitForCalls("GET /api/dhcp-backend");
  await pause(300);
};
async function save(h, frame, where = ".cbi-page-actions .cbi-button-save") {
  await frame.click(where);
  await h.until(async () => !(await frame.$(`${where}.spinning`)), "saved");
  await pause(300);
}
const pick = async (frame, name, value) => {
  await frame.click(`#modal_overlay [data-name="${name}"] .cbi-dropdown`);
  await frame.click(`#modal_overlay [data-name="${name}"] .cbi-dropdown > .dropdown > li[data-value="${value}"]`);
  await pause(100);
};
const saveDialog = async (h, frame) => {
  await save(h, frame, "#modal_overlay .button-row .cbi-button-positive");
  await frame.waitForFunction(() => !document.body.classList.contains("modal-overlay-active"));
};
const ask = async (h, frame) => {
  const { length } = h.gw.calls("GET /api/dhcp-backend");
  await h.bridge(frame, { type: "uci.revert" });
  await h.gw.waitForCalls("GET /api/dhcp-backend", length + 1);
  await pause(200);
};

keaTest("Network > DHCP: what Kea has taken over is inactive, and a Save keeps it", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan4 });
  const before = structuredClone(uci.dhcp);
  const frame = await openDhcp(h);
  assert.deepEqual(await inactive(frame), DEVICE_WIDE.concat("hostsdir", "leasefile", "leasetrigger").sort());
  assert.deepEqual(await mutedTabs(frame), ["files", "tagsparent"]);
  assert.equal((await notes(frame))[0], `Kea DHCP hands out the IPv4 addresses on: lan. ${REASON}`);
  assert.equal((await links(frame))[0], "admin/services/kea/dhcp4");

  await tab(frame, "dnsmasq");
  // What is stored can be read, also behind the tabs in a tab.
  await frame.click('#cbi-dhcp-dnsmasq li[data-tab="tagsparent"] > a');
  await frame.click('#cbi-dhcp-dnsmasq li[data-tab="settags"] > a');
  assert.equal(await h.visible('.cbi-value[data-name="__settags__"]', frame), true);
  await frame.click('#cbi-dhcp-dnsmasq li[data-tab="general"] > a');
  await frame.fill('[data-name="domain"] input', "home");
  await save(h, frame);
  assert.deepEqual(uci.dhcp.main, { ...before.main, domain: "home" });
  assert.deepEqual(uci.dhcp.odhcpd, before.odhcpd);
  // LuCI has drawn the form anew.
  assert.equal((await inactive(frame)).length, DEVICE_WIDE.length + 3);
});

keaTest("Network > DHCP: dnsmasq and odhcpd keep the settings for what they still serve", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan });
  const frame = await openDhcp(h);
  assert.deepEqual(await inactive(frame), DEVICE_WIDE);
  // dnsmasq is the server for DHCPv6.
  h.gw.state.dhcp = { ...KEA.lan, dnsmasq_ipv6: true, odhcpd: false };
  await ask(h, frame);
  assert.deepEqual(await inactive(frame), ["dhcp_boot", "maindhcp"]);
  // Kea has DHCPv6 only.
  h.gw.state.dhcp = KEA.lan6;
  await ask(h, frame);
  assert.deepEqual(await inactive(frame), ["__pxe6__"]);
  assert.equal((await links(frame))[0], "admin/services/kea/dhcp6");
  // A switch is never locked while it is on: it may have to go off.
  uci.dhcp.odhcpd.maindhcp = "1";
  h.gw.state.dhcp = KEA.lan;
  await h.open(INTERFACES);
  assert.deepEqual(await inactive(await openDhcp(h)), DEVICE_WIDE.filter((name) => name !== "maindhcp"));
});

keaTest("Network > DHCP: several instances of dnsmasq", {}, async (h) => {
  const second = { ".type": "dnsmasq", ".name": "second", ".index": 8, ".anonymous": false, domain: "two", authoritative: "1", leasefile: "/tmp/two.leases", dhcpleasemax: "7" };
  const { uci } = router(h.gw, { dhcp: KEA.lan, change: (all) => (all.dhcp.second = { ...second }) });
  const first = structuredClone(uci.dhcp.main);
  const frame = await openDhcp(h);
  assert.equal((await inactive(frame)).filter((name) => name === "authoritative").length, 2);
  await tab(frame, "dnsmasq");
  await frame.fill('[data-field="cbid.dhcp.second.domain"] input', "deux");
  await save(h, frame);
  assert.deepEqual([uci.dhcp.main, uci.dhcp.second], [first, { ...second, domain: "deux" }]);
});

keaTest("the settings of an interface: inactive in every opening, and a Save keeps them", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan });
  // Nobody could correct it here, so it is no error and does not stop the Save.
  uci.dhcp.lan.start = "none";
  const before = structuredClone(uci.dhcp.lan);
  for (const leasetime of ["1h", "2h"]) {
    const frame = await openPool(h);
    // odhcpd serves DHCPv6 with the same lease time.
    assert.deepEqual(await inactive(frame, "#modal_overlay"), POOL);
    assert.deepEqual(await mutedTabs(frame), ["ipv4"]);
    assert.deepEqual(await notes(frame), [REASON, "Managed by Kea DHCP."]);
    await frame.fill('#modal_overlay [data-name="leasetime"] input', leasetime);
    // LuCI checks every field again after a change, and counts the errors.
    await frame.press('#modal_overlay [data-name="leasetime"] input', "Tab");
    await pause(200);
    assert.equal(await frame.$$eval("#modal_overlay :is(.cbi-input-invalid, [data-errors])", (list) => list.length), 0);
    await saveDialog(h, frame);
    assert.deepEqual(uci.dhcp.lan, { ...before, leasetime });
  }
});

keaTest("the settings of an interface: nothing of DHCP is left to dnsmasq and odhcpd", {}, async (h) => {
  const off6 = (all) => Object.assign(all.dhcp.lan, { dhcpv6: "disabled", dhcpv6_pd: "0", dhcpv6_pd_min_len: "62" });
  const { uci } = router(h.gw, { dhcp: KEA.both, change: off6 });
  const before = structuredClone(uci.dhcp.lan);
  const frame = await openPool(h);
  const names = await inactive(frame, "#modal_overlay");
  assert.deepEqual(names, POOL.concat("_ra_pio_flags", "dhcpv6", "dynamicdhcp", "leasetime").sort());
  // The hidden tab with the options for DHCPv6 stays hidden.
  assert.equal(await h.visible('#cbi-dhcp-dhcp > .cbi-tabmenu > li[data-tab="dhcpv6"]', frame), false);
  await saveDialog(h, frame);
  // LuCI would delete each of the values for DHCPv6.
  assert.deepEqual(uci.dhcp.lan, before);
});

keaTest("DHCPv6 that is on for the interface is not locked, and dhcpv6=disabled survives beside Kea for IPv4", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: { ...KEA.both, served: served() }, change: (all) => (all.dhcp.lan.dhcpv6 = "relay") });
  let frame = await openPool(h);
  assert.deepEqual((await inactive(frame, "#modal_overlay")).filter((name) => /v6$|pio/.test(name)), []);
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.lan.dhcpv6, "relay");
  uci.dhcp.lan.dhcpv6 = "disabled";
  h.gw.state.dhcp = KEA.lan4;
  await h.open(DHCP);
  frame = await openPool(h);
  assert.equal((await inactive(frame, "#modal_overlay")).includes("dhcpv6"), false);
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.lan.dhcpv6, "disabled");
});

keaTest("two servers for one network: nothing is locked, the notice names the switch", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.conflict, change: (all) => (all.dhcp.lan.dhcpv4 = "server") });
  const both = "Kea DHCP and this router's own DHCP server are both set to hand out IPv4 addresses on: lan.";
  const text = `${both} Set "DHCPv4 Service" there to "disabled", then Kea can take over. ${DNS}`;
  let frame = await openDhcp(h);
  assert.deepEqual([await inactive(frame), await mutedTabs(frame), await notes(frame), await links(frame)], [[], [], [text], [INTERFACES]]);
  frame = await openPool(h);
  assert.deepEqual([await inactive(frame), await notes(frame), await links(frame)], [[], [text], []]);
  // As the notice says.
  await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
  await pick(frame, "dhcpv4", "disabled");
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.lan.dhcpv4, "disabled");
  // Done, but not in force yet.
  frame = await openDhcp(h);
  assert.deepEqual(await notes(frame), [`${both} ${DNS} Apply the changes, then Kea can take over.`]);
  // LuCI cannot store "disabled" for DHCPv6 where dnsmasq is the server, so no
  // button leads to that field.
  h.gw.state.dhcp = { ...KEA.conflict, v4: { kea: "off" }, v6: { kea: "active", conflict: ["lan"] }, dnsmasq_ipv6: true };
  await ask(h, frame);
  assert.match((await notes(frame))[0], /IPv6 addresses on: lan\. In \/etc\/config\/dhcp, set the option dhcpv6 of these interfaces to "disabled"/);
  assert.deepEqual(await links(frame), []);
});

for (const ra of [true, false]) {
  keaTest(`DHCPv6 goes to Kea as the notice says: only that option changes${ra ? "" : ", also without router advertisements"}`, {}, async (h) => {
    const conflict = { ...KEA.conflict, v4: { kea: "off" }, v6: { kea: "active", conflict: ["lan"] } };
    // LuCI stores the second one with every Save.
    const more = { dhcpv4: "server", ipv6_only_preferred: "0", dhcpv6_pd: "0", dhcpv6_pd_min_len: "62", dns: ["2001:db8::53"], domain: ["lan.example"] };
    const { uci } = router(h.gw, { dhcp: conflict, change: (all) => Object.assign(all.dhcp.lan, more) });
    if (!ra) for (const name of ["ra", "ra_flags", "ra_preference"]) delete uci.dhcp.lan[name];
    const { dhcpv6: _, ...rest } = structuredClone(uci.dhcp.lan);
    let frame = await openPool(h);
    assert.match((await notes(frame))[0], /IPv6 addresses on: lan\. Set "DHCPv6-Service" there to "disabled"/);
    await frame.click('#modal_overlay li[data-tab="ipv6"] > a');
    await pick(frame, "dhcpv6", "");
    await saveDialog(h, frame);
    assert.deepEqual(uci.dhcp.lan, rest);
    h.gw.state.dhcp = KEA.lan6;
    await h.open(DHCP);
    frame = await openPool(h);
    await saveDialog(h, frame);
    assert.deepEqual(uci.dhcp.lan, rest, "with the next Save, too");
  });
}

keaTest("the notice calls the switch as the page does in its language", {}, async (h) => {
  // As in LuCI's German catalog; the sentence itself is not translated here.
  h.gw.state.i18n = catalog({ "DHCPv4 Service": "<abbr title=\"Dynamic Host Configuration Protocol\">DHCPv4</abbr> Dienst", disabled: "deaktiviert" });
  router(h.gw, { dhcp: KEA.conflict, change: (all) => (all.dhcp.lan.dhcpv4 = "server") });
  const frame = await openPool(h);
  assert.match((await notes(frame))[0], /Set "DHCPv4 Dienst" there to "deaktiviert"/);
  assert.match(await frame.textContent('[data-name="dhcpv4"]'), /DHCPv4 Dienst.*deaktiviert/s);
});

keaTest("a second server for DHCPv4 on another interface gets a warning, its switch is open", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: { ...KEA.lan, served: served({ v6: true }, { v4: true }) }, change: (all) => (all.dhcp.guest = guestPool()) });
  const second = "A second DHCPv4 server cannot run beside Kea, not even on another interface.";
  const facts = `This router's own DHCP server is still set to hand out IPv4 addresses on: guest. ${DNS} ${second}`;
  const text = `${facts} Set "DHCPv4 Service" there to "disabled". If devices there need addresses, let Kea hand them out.`;
  let frame = await openDhcp(h);
  assert.deepEqual([(await notes(frame))[1], (await links(frame))[1]], [text, INTERFACES]);
  // It is not known yet which networks Kea has: the port is taken all the same.
  const { dhcp } = h.gw.state;
  h.gw.state.dhcp = { ...dhcp, v4: { kea: "active" } };
  await ask(h, frame);
  assert.deepEqual([await inactive(frame), await notes(frame)], [[], [text]]);
  h.gw.state.dhcp = dhcp;
  frame = await openPool(h, "guest");
  assert.deepEqual([await inactive(frame, "#modal_overlay"), await notes(frame), await links(frame)], [[], [text], ["admin/services/kea/dhcp4"]]);
  // Off there as well: only the switch itself is locked, and the reason is
  // not that Kea serves this network.
  await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
  await pick(frame, "dhcpv4", "disabled");
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.guest.dhcpv4, "disabled");
  frame = await openDhcp(h);
  assert.equal((await notes(frame))[1], `${facts} Apply the changes.`);
  h.gw.state.dhcp = KEA.lan;
  await ask(h, frame);
  assert.equal((await notes(frame)).some((note) => /guest/.test(note)), false);
  frame = await openPool(h, "guest");
  assert.deepEqual([await inactive(frame, "#modal_overlay"), await notes(frame)], [["dhcpv4"], [`Kea DHCP hands out the IPv4 addresses on: lan. ${second}`]]);
  frame = await h.open(DHCP).then(() => openPool(h));
  assert.equal((await notes(frame)).some((note) => /guest/.test(note)), false);
});

keaTest("a value that somebody deletes and then hides is gone", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan6, change: (all) => Object.assign(all.dhcp.lan, { dhcpv6: "disabled", dns: ["2001:db8::53"], domain: ["lan.example"] }) });
  const frame = await openPool(h);
  await frame.click('#modal_overlay li[data-tab="ipv6"] > a');
  const entry = '#modal_overlay [data-name="dns"] .item';
  await frame.focus(entry);
  await frame.press(entry, "Delete");
  await pick(frame, "ra", "");
  await saveDialog(h, frame);
  const { ra, dns, domain } = uci.dhcp.lan;
  assert.deepEqual([ra, dns, domain], [undefined, undefined, ["lan.example"]]);
});

keaTest('"Ignore interface" beside Kea: a word before it is switched off, on any interface', {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan, change: (all) => (all.dhcp.guest = guestPool({ ignore: "1" })) });
  let frame = await openPool(h, "guest");
  assert.deepEqual(await notes(frame), ['Before you switch this off, set "DHCPv4 Service" to "disabled".']);
  // Kea has the port also while it is not known which networks it serves.
  h.gw.state.dhcp = { ...KEA.lan, v4: { kea: "active" } };
  await ask(h, frame);
  assert.deepEqual(await notes(frame), ['Before you switch this off, set "DHCPv4 Service" to "disabled".']);
  uci.dhcp.guest.dhcpv4 = "disabled";
  await h.open(DHCP);
  frame = await openPool(h, "guest");
  assert.equal((await notes(frame)).some((note) => /Before/.test(note)), false);
});

keaTest("a setting that Kea takes over while somebody edits it shows what is stored", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.starting });
  // LuCI stores this one with every Save.
  uci.dhcp.lan.ipv6_only_preferred = "0";
  const before = structuredClone(uci.dhcp.lan);
  const frame = await openPool(h);
  const field = (name) => `#modal_overlay [data-name="${name}"] input`;
  const type = async (name, value, where = "") => {
    await frame.fill(field(name).replace(" input", `${where} input`), value);
    await frame.press(field(name).replace(" input", `${where} input`), where ? "Enter" : "Tab");
  };
  await type("dhcp_option", "3,192.0.2.9", " .add-item");
  await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
  await type("start", "x9");
  await type("limit", "77");
  await frame.click('#modal_overlay [data-name="dhcpv4"] .cbi-dropdown');
  await pause(200);
  const state = () =>
    frame.evaluate(() => {
      const all = (selector) => [...document.querySelectorAll(`#modal_overlay ${selector}`)];
      const shown = ["start", "limit", "dhcp_option"].map((name) => all(`[data-name="${name}"] input`).map((i) => i.value).filter(Boolean).join());
      return { shown, errors: all("[data-errors], .cbi-input-invalid").length, open: all(".cbi-dropdown[open]").length };
    });
  const typed = await state();
  assert.deepEqual([typed.shown.slice(0, 2), typed.errors > 0, typed.open], [["x9", "77"], true, 1]);
  h.gw.state.dhcp = KEA.lan;
  await ask(h, frame);
  const stored = { shown: ["100", "150", "6,192.0.2.1"], errors: 0, open: 0 };
  assert.deepEqual(await state(), stored);
  // Nothing of it stays behind and stops the Save when Kea is off.
  h.gw.state.dhcp = KEA.off;
  await ask(h, frame);
  assert.deepEqual(await state(), stored);
  await saveDialog(h, frame);
  assert.deepEqual(uci.dhcp.lan, before);
});

keaTest("a field in which somebody is typing when Kea takes over shows what is stored, too", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.starting });
  const frame = await openPool(h);
  const value = (selector) => frame.$eval(selector, (input) => input.value);
  const lock = async (dhcp) => {
    h.gw.state.dhcp = dhcp;
    await ask(h, frame);
  };
  const add = '#modal_overlay [data-name="dhcp_option"] .add-item input';
  await frame.click(add);
  await h.page.keyboard.type("3,192.0.2.9");
  await lock(KEA.lan);
  assert.equal(await value(add), "");
  await lock(KEA.starting);
  await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
  const start = '#modal_overlay [data-name="start"] input';
  await frame.click(start, { clickCount: 3 });
  await h.page.keyboard.type("x9");
  assert.equal(await value(start), "x9");
  await lock(KEA.lan);
  assert.equal(await value(start), "100");
  await lock(KEA.off);
  assert.equal(await frame.$$eval("#modal_overlay :is([data-errors], .cbi-input-invalid)", (list) => list.length), 0);
  await saveDialog(h, frame);
  assert.deepEqual([uci.dhcp.lan.start, uci.dhcp.lan.dhcp_option], ["100", ["6,192.0.2.1"]]);
});

keaTest("the words beside settings that still count, or that HA Cluster has switched", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: { ...KEA.lan4, dnsmasq_ipv6: true, odhcpd: false } });
  let frame = await openPool(h);
  // dnsmasq takes the options for IPv6 from the same list.
  assert.deepEqual(await inactive(frame, "#modal_overlay"), POOL.filter((name) => !name.startsWith("dhcp_option")));
  assert.deepEqual(await notes(frame), ['Only entries that begin with "option6:" still count. Kea DHCP sends the options for IPv4.', "Managed by Kea DHCP."]);
  // Off by "Ignore interface": without a word, DHCPv4 would be on again with it.
  uci.dhcp.lan = { ...uci.dhcp.lan, ignore: "1", dhcpv4: "server", ha_cluster_dhcpv4: "server" };
  await h.open(DHCP);
  frame = await openPool(h);
  const names = await inactive(frame, "#modal_overlay");
  assert.deepEqual([names.includes("dhcpv4"), names.includes("ignore"), names.includes("dhcp_option")], [false, false, true]);
  assert.deepEqual((await notes(frame)).filter((text) => text !== REASON), [
    'Before you switch this off, set "DHCPv4 Service" to "disabled".',
    `${REASON} HA Cluster has switched DHCPv4 off here. Change it on the page "High Availability".`,
  ]);
});

keaTest("a Kea that does not run locks nothing and says so; one that starts says nothing", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: { ...KEA.failing, served: served({ v6: true }) } });
  const failing = "Kea is switched on for DHCPv4, but it does not run or does not listen. The settings here stay active.";
  const text = `${failing} Restart Kea to let it try again.`;
  const SERVICES = "admin/services/kea/services";
  let frame = await openDhcp(h);
  assert.deepEqual([await inactive(frame), await mutedTabs(frame), await notes(frame), await links(frame)], [[], [], [text], [SERVICES]]);
  h.gw.state.dhcp = KEA.starting;
  await ask(h, frame);
  assert.deepEqual([await inactive(frame), await notes(frame)], [[], []]);
  h.gw.state.dhcp = { ...KEA.failing, served: served({ v6: true }) };
  frame = await openPool(h);
  assert.deepEqual([await inactive(frame), await notes(frame)], [[], [text]]);
  // dnsmasq was first and has the port.
  const cause =
    "This router's own DHCP server is still set to hand out IPv4 addresses on: lan. A second DHCPv4 server cannot run beside Kea, not even on another interface. " +
    'If Kea is to take over, set "DHCPv4 Service" there to "disabled", then restart Kea.';
  uci.dhcp.lan.dhcpv4 = "server";
  h.gw.state.dhcp = KEA.failing;
  frame = await openDhcp(h);
  assert.deepEqual([await inactive(frame), await notes(frame), await links(frame)], [[], [failing, cause], [SERVICES, INTERFACES]]);
  frame = await openPool(h);
  assert.deepEqual([await notes(frame), await links(frame)], [[failing, cause], [SERVICES]]);
  await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
  await pick(frame, "dhcpv4", "disabled");
  await saveDialog(h, frame);
  frame = await openDhcp(h);
  assert.deepEqual(await notes(frame), [`${failing} Apply the changes, then restart Kea.`]);
  // For DHCPv6 the port can be shared: no word about the other server.
  h.gw.state.dhcp = { ...KEA.failing, v4: { kea: "off" }, v6: { kea: "failing" } };
  await ask(h, frame);
  assert.deepEqual(await notes(frame), [text.replace("DHCPv4", "DHCPv6")]);
});

keaTest("Kea is switched off while the page is open: everything is back, and works", {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan });
  const frame = await openDhcp(h);
  assert.equal((await inactive(frame)).length, DEVICE_WIDE.length);
  h.gw.state.dhcp = KEA.off;
  await ask(h, frame);
  const left = () => frame.$$eval("[data-luci-rs-kea], .luci-rs-kea, [inert]", (list) => list.length);
  assert.equal(await left(), 0);
  await tab(frame, "dnsmasq");
  await frame.fill('[data-name="dhcpleasemax"] input', "42");
  await save(h, frame);
  assert.equal(uci.dhcp.main.dhcpleasemax, "42");
  h.gw.state.dhcp = KEA.lan;
  await ask(h, frame);
  assert.equal((await inactive(frame)).length, DEVICE_WIDE.length);
});

keaTest("without Kea the pages are those of LuCI", {}, async (h) => {
  router(h.gw);
  const own = (frame) =>
    frame.evaluate(() => ({
      marks: document.querySelectorAll("[data-luci-rs-kea], .luci-rs-kea, [inert]").length,
      parse: [...document.querySelectorAll("[data-field]")].filter((el) => Object.hasOwn(L.dom.findClassInstance(el), "parse")).length,
      fields: document.querySelectorAll("[data-field]").length > 10,
    }));
  assert.deepEqual(await own(await openDhcp(h)), { marks: 0, parse: 0, fields: true });
  assert.deepEqual(await own(await openPool(h)), { marks: 0, parse: 0, fields: true });
});

keaTest("an account without Kea's pages gets the notices without links", { account: { kea: false } }, async (h) => {
  router(h.gw, { dhcp: KEA.both });
  const frame = await openDhcp(h);
  assert.equal((await inactive(frame)).includes("authoritative"), true);
  assert.deepEqual(await links(frame), []);
  const texts = (await notes(frame)).join(" ");
  assert.match(texts, /IPv4 addresses on: lan\. Kea DHCP hands out the IPv6 addresses on: lan\./);
  assert.doesNotMatch(texts, /shown in Kea/);
});

keaTest("the link of a notice opens Kea's page in the shell", {}, async (h) => {
  router(h.gw, { dhcp: KEA.lan });
  h.gw.view("kea/dhcp4", `'use strict'; 'require view'; return view.extend({ render: () => E('p', 'Kea') });`);
  const frame = await openDhcp(h);
  await frame.click(".alert-message.luci-rs-kea a");
  await h.page.waitForURL(/#\/admin\/services\/kea\/dhcp4$/);
});

keaTest("static leases and relays stay usable, with a word about Kea", {}, async (h) => {
  const relay = (index, address) => ({ ".type": "relay", ".name": `r${index}`, ".index": index, local_addr: address, server_addr: address });
  const { uci } = router(h.gw, { dhcp: KEA.lan, change: (all) => (all.dhcp.r10 = relay(10, "2001:db8::1")) });
  let frame = await openDhcp(h);
  const lease = "A name with an address still makes a DNS entry here. Reservations for DHCPv4 are made in Kea DHCP.";
  const warning = "A relay for DHCPv4 can conflict with Kea DHCP.";
  assert.equal((await notes(frame)).includes(lease), true);
  assert.equal((await notes(frame)).includes(warning), false, "Kea does not serve DHCPv6 here");
  await frame.click('.cbi-section-table-row[data-section-id="printer"] .cbi-button-edit');
  await frame.waitForSelector("#modal_overlay .luci-rs-kea");
  assert.equal(await frame.textContent("#modal_overlay .luci-rs-kea span"), lease);
  await frame.fill('#modal_overlay [data-name="name"] input', "scanner");
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.printer.name, "scanner");
  uci.dhcp.r11 = relay(11, "192.0.2.1");
  await h.open(INTERFACES);
  frame = await openDhcp(h);
  assert.equal((await notes(frame)).includes(warning), true);
});

keaTest('"Set up DHCP Server" leaves DHCPv4 off beside Kea', {}, async (h) => {
  const { uci } = router(h.gw, { dhcp: KEA.lan, change: (all) => delete all.dhcp.guest });
  const BUTTON = "#modal_overlay #cbi-dhcp-dhcp .cbi-section-create .cbi-button-add";
  let frame = await openPool(h, "guest");
  assert.deepEqual(await notes(frame), ["Kea DHCP hands out the IPv4 addresses on: lan. \"Set up DHCP Server\" leaves DHCPv4 switched off here."]);
  await frame.click(BUTTON);
  await h.until(() => uci.dhcp.guest || h.gw.rpcCalls("uci", "add").length, "the section is there");
  await frame.waitForSelector('#modal_overlay [data-name="dhcpv4"]', { state: "attached" });
  await settled(h);
  assert.deepEqual(await inactive(frame, "#modal_overlay"), ["dhcpv4"]);
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.guest.dhcpv4, "disabled");
  // Beside a Kea that does not run it is what LuCI makes of it.
  delete uci.dhcp.guest;
  h.gw.state.dhcp = KEA.failing;
  await h.open(DHCP);
  frame = await openPool(h, "guest");
  await frame.click(BUTTON);
  await frame.waitForSelector('#modal_overlay [data-name="dhcpv4"]', { state: "attached" });
  await saveDialog(h, frame);
  assert.equal(uci.dhcp.guest.dhcpv4, "server");
});

keaTest("the status overview: no reservations for Kea's leases, and a way to them", {}, async (h) => {
  const device = router(h.gw, { dhcp: KEA.lan });
  const frame = await h.start("admin/status/overview");
  await frame.waitForSelector("#status_leases6 .cbi-button-apply");
  await settled(h);
  const buttons = () => frame.$$eval("#status_leases .cbi-button-apply, #status_leases6 .cbi-button-apply", (list) => list.map((b) => b.inert));
  const text = ["Kea DHCP hands out the IPv4 addresses on: lan. The current leases are shown in Kea DHCP."];
  assert.deepEqual([await buttons(), await notes(frame), await links(frame)], [[true, false], text, ["admin/services/kea/leases"]]);
  // LuCI fills the card again every few seconds.
  await frame.evaluate(() => (document.querySelector("#view table").dataset.old = "1"));
  await frame.waitForFunction(() => !document.querySelector("#view table[data-old]"), null, { timeout: 15000 });
  await h.until(async () => JSON.stringify(await buttons()) === "[true,false]", "the new button is inactive too");
  assert.deepEqual(await notes(frame), text);
  device.leases = { dhcp_leases: [], dhcp6_leases: [] };
  await frame.waitForFunction(() => !document.querySelector("#view .cbi-button-apply"), null, { timeout: 15000 });
  assert.deepEqual(await notes(frame), text);
  // "Hide" folds the notice in with the card.
  await frame.click("#view .cbi-title :is(button, .label)");
  assert.equal(await h.visible("#view .luci-rs-kea", frame), false);
});

keaTest("the status overview: odhcpd still serves another network", {}, async (h) => {
  router(h.gw, { dhcp: { ...KEA.lan6, served: served({ v4: true }, { v6: true }) } });
  const frame = await h.start("admin/status/overview");
  await frame.waitForSelector("#status_leases6 .cbi-button-apply");
  await settled(h);
  assert.equal((await notes(frame)).length, 1);
  assert.equal(await frame.$eval("#status_leases6 .cbi-button-apply", (button) => button.inert), false);
  h.gw.state.dhcp = KEA.lan6;
  await ask(h, frame);
  assert.equal(await frame.$eval("#status_leases6 .cbi-button-apply", (button) => button.inert), true);
});

keaTest("the Dashboard application: the notice is with the leases, and stays", {}, async (h) => {
  const device = router(h.gw, { dhcp: KEA.lan });
  const frame = await h.start("admin/dashboard");
  await frame.waitForSelector('.Dashboard [data-tab="dhcp"] table');
  await settled(h);
  const NOTE = ".Dashboard .luci-rs-kea";
  assert.equal((await notes(frame)).length, 1);
  device.leases = { dhcp_leases: [], dhcp6_leases: [] };
  await frame.waitForFunction(() => /No active leases/.test(document.querySelector("#view table").textContent), null, { timeout: 15000 });
  assert.equal((await notes(frame)).length, 1);
  const [menu, note, card] = await Promise.all([".Dashboard .cbi-tabmenu", NOTE, ".Dashboard .cbi-map-tabbed"].map((s) => h.box(s, frame)));
  assert.ok(menu.bottom <= note.top && note.bottom <= card.top, "between the tabs and the card");
  await frame.click('.Dashboard li[data-tab="layout"] > a');
  assert.equal(await h.visible(NOTE, frame), false);
});

for (const [size, viewport] of [["a phone", PHONE], ["a narrow phone", { width: 360, height: 740 }]]) {
  keaTest(`the notices and the marks fit on ${size}`, { viewport }, async (h) => {
    router(h.gw, { dhcp: { ...KEA.both, v4: { kea: "active", taken: ["lan"], conflict: ["guest"] }, v6: { kea: "failing" } } });
    const outside = (frame) =>
      frame.evaluate(() => {
        const edge = document.documentElement.clientWidth;
        const wide = [...document.querySelectorAll(".luci-rs-kea, .luci-rs-kea *, [data-luci-rs-kea], [data-luci-rs-kea] *")].filter((el) => {
          const { left, right, width } = el.getBoundingClientRect();
          return width && (left < 0 || right > edge + 0.5);
        });
        return [document.documentElement.scrollWidth - edge, wide.map((el) => el.outerHTML.slice(0, 80))];
      });
    let frame = await openDhcp(h);
    assert.equal((await notes(frame)).length, 7);
    assert.deepEqual(await outside(frame), [0, []]);
    await tab(frame, "dnsmasq");
    assert.deepEqual(await outside(frame), [0, []]);
    frame = await openPool(h);
    await frame.click('#modal_overlay li[data-tab="ipv4"] > a');
    assert.deepEqual(await outside(frame), [0, []]);
  });
}
