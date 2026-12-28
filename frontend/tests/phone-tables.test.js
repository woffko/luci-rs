"use strict";
/* Tables of LuCI pages on a phone: the rules of luci-rs-compat.css together
 * with the marks shim.js sets. The tables are markup as LuCI's ui.js and
 * form.js write it; the last tests run the real ones (see lib/luci-feed.js). */
const fs = require("node:fs");
const path = require("node:path");
const { DESKTOP, PHONE, assert, browserTest } = require("./lib/harness");
const { catalog } = require("./lib/source");

const WIDTHS = [390, 360, 320];
const phone = (width) => ({ ...PHONE, width });

// ---- lease lists -----------------------------------------------------------

/** The column names of a lease list, as in LuCI's catalogs. */
const COLUMNS = ["Interface", "Hostname", "IPv4 address", "MAC address", "DUID", "IAID", "Remaining time", "Static Lease"];
const LANGUAGES = {
  en: { button: "Reserve IP" },
  de: {
    button: "IP reservieren",
    "IPv4 address": "IPv4 Adresse",
    "MAC address": "MAC-Adresse",
    "Remaining time": "Verbleibende Zeit",
    "Static Lease": "Statische Reservierung",
  },
  ru: {
    button: "Закрепить IP",
    Interface: "Интерфейс",
    Hostname: "Имя хоста",
    "IPv4 address": "IPv4-адрес",
    "MAC address": "MAC-адрес",
    "Remaining time": "Остаток времени",
    "Static Lease": "Бессрочная аренда",
  },
  pt: {
    button: "Reservar IP",
    Hostname: "Nome do Host",
    "IPv4 address": "Endereço IPv4",
    "MAC address": "Endereço MAC",
    "Remaining time": "Tempo restante",
    "Static Lease": "Concessão estática",
  },
};
const LEASES = [
  ["br-lan", "desktop-one", "192.0.2.10", "00:11:22:33:44:55", "-", "-", "8h 11m 16s"],
  ["br-lan", "a-rather-long-host-name-of-a-plug-1234", "192.0.2.118", "00:11:22:33:44:66", "-", "-", "11h 58m 31s"],
];

function leaseList(language, button = LANGUAGES[language].button) {
  const own = LANGUAGES[language];
  const title = (name) => own[name] || name;
  const cell = (value, i) => `<td class="td" data-title="${title(COLUMNS[i])}" data-test="${COLUMNS[i]}">${value}</td>`;
  const row = (values) => `<tr class="tr">${values.map(cell).join("")}
    <td class="td cbi-section-actions" data-title="${title("Static Lease")}" data-test="button"><button class="cbi-button cbi-button-apply">${button}</button></td></tr>`;
  return `<div class="cbi-section"><h3>Active DHCP Leases</h3><table class="table leases">
    <tr class="tr table-titles">${COLUMNS.map((c) => `<th class="th">${title(c)}</th>`).join("")}</tr>${LEASES.map(row).join("")}</table></div>`;
}

/** What each lease looks like: its lines from top to bottom, each with the
 * columns from left to right, a column name written out as "name: "; and how
 * far the list runs out of its card. */
function leaseLines(frame) {
  return frame.evaluate(() => {
    const rows = Array.from(document.querySelectorAll(".table.leases .tr:not(.table-titles)"));
    const lines = rows.map((row) => {
      const cells = Array.from(row.children, (td) => {
        // Where the text begins: a long host name wraps beside its button.
        const text = document.createRange();
        text.selectNodeContents(td.querySelector("button") || td);
        const { left, top, bottom } = text.getClientRects()[0];
        const name = getComputedStyle(td, "::before").content;
        return { name: (["none", "normal"].includes(name) ? "" : "name: ") + td.dataset.test, left, middle: (top + bottom) / 2 };
      });
      cells.sort((a, b) => a.middle - b.middle);
      const out = [];
      for (const c of cells) {
        const line = out[out.length - 1];
        if (line && c.middle - line[0].middle < 8) line.push(c);
        else out.push([c]);
      }
      return out.map((line) => line.sort((a, b) => a.left - b.left).map((c) => c.name));
    });
    const card = document.querySelector(".cbi-section");
    return { lines, overflow: card.scrollWidth - card.clientWidth };
  });
}

const FIRST_LINE = ["Hostname", "Interface", "button"];

for (const language of Object.keys(LANGUAGES)) {
  for (const width of WIDTHS) {
    browserTest(`a lease is two lines on a phone, ${language}, ${width} px`, { viewport: phone(width) }, async (h) => {
      h.gw.state.i18n = catalog(LANGUAGES[language]);
      const frame = await h.start("admin/system/flash");
      await h.setView(frame, leaseList(language));
      const { lines, overflow } = await leaseLines(frame);
      assert.equal(overflow, 0);
      for (const lease of lines) {
        assert.deepEqual(lease[0], FIRST_LINE);
        // The columns without a value that explains itself keep their name.
        assert.deepEqual(lease.slice(1).flat(), ["IPv4 address", "MAC address", "name: DUID", "name: IAID", "Remaining time"]);
      }
    });
  }
}

browserTest("a lease list with unknown column names keeps the names, and the button closes a lease", { viewport: phone(320) }, async (h) => {
  // Russian names, and a catalog that does not know them.
  const frame = await h.start("admin/system/flash");
  await h.setView(frame, leaseList("ru"));
  const { lines, overflow } = await leaseLines(frame);
  assert.equal(overflow, 0);
  for (const lease of lines) {
    const cells = lease.flat();
    assert.deepEqual(cells.slice(0, -1), COLUMNS.slice(0, -1).map((c) => `name: ${c}`));
    assert.equal(cells.at(-1), "button");
  }
});

// ---- other tables ----------------------------------------------------------

const LONG = "2001:db8:1234:5678:9abc:def0:1234:5678/128";

for (const width of WIDTHS) {
  browserTest(`R3-S13 a plain table with two long values stays in its card, ${width} px`, { viewport: phone(width) }, async (h) => {
    const frame = await h.start("admin/system/flash");
    await h.setView(frame, `<div class="cbi-section"><h3>Files</h3><table><tr><td>Name</td><td>${LONG}</td><td>/usr/lib/${LONG}</td></tr></table></div>`);
    assert.equal(await frame.$$eval("[data-luci-rs-long]", (cells) => cells.length), 2);
    assert.equal(await frame.$eval(".cbi-section", (card) => card.scrollWidth - card.clientWidth), 0);
  });
}

browserTest("R3-S13 a select with buttons after it is not wider than its cell, 320 px", { viewport: phone(320) }, async (h) => {
  const pick = '<select class="cbi-input-select"><option>main</option></select> <button class="btn cbi-button">Save</button> <button class="btn cbi-button">Clear</button>';
  const frame = await h.start("admin/system/flash");
  await h.setView(frame, `<div class="cbi-section"><table class="table">
    <tr class="tr table-titles"><th class="th">MAC</th><th class="th">Network</th><th class="th">Role</th></tr>
    <tr class="tr"><td class="td" data-title="MAC">00:11:22:33:44:55</td><td class="td" data-title="Network">lan</td><td class="td" data-title="Role">${pick}</td></tr></table></div>`);
  const room = await frame.$eval('[data-title="Role"]', (td) => td.getBoundingClientRect().right - parseFloat(getComputedStyle(td).paddingRight));
  const { right } = await h.box("select", frame);
  assert.ok(right <= room, `${right} <= ${room}`);
});

// ---- the real tables of LuCI -----------------------------------------------

const noFeed = process.env.LUCI_RS_LUCI_FEED ? false : "set LUCI_RS_LUCI_FEED to a checkout of the LuCI feed";
const PO = path.join(process.env.LUCI_RS_LUCI_FEED || "", "modules/luci-base/po");

/** What the catalog of luci-base says for `names`. */
function feedCatalog(language, names) {
  const po = fs.readFileSync(path.join(PO, language, "base.po"), "utf8");
  const own = {};
  for (const name of names) {
    const m = new RegExp(`\\nmsgid "${name}"\\nmsgstr ("(?:[^"\\\\]|\\\\.)+")`).exec(po);
    if (m) own[name] = JSON.parse(m[1]);
  }
  return own;
}

browserTest("the lease list of the real Dashboard in Russian", { luci: true, viewport: PHONE, gateway: { statusCards: ["40_dhcp.js"] } }, async (h) => {
  const own = feedCatalog("ru", ["Hostname", "Interface", "IPv4 address", "MAC address", "Remaining time", "Reserve IP"]);
  h.gw.state.i18n = catalog(own);
  h.gw.rpc("file", "list", (c) => (c.params.path.endsWith("/view/status/include") ? { entries: [{ name: "40_dhcp.js", type: "file" }] } : undefined));
  h.gw.rpc("luci", "getFeatures", { odhcpd: { dhcpv4: true, dhcpv6: true }, dnsmasq: {} });
  h.gw.rpc("luci-rpc", "getHostHints", {});
  h.gw.rpc("uci", "get", { values: {} });
  h.gw.rpc("luci-rpc", "getDHCPLeases", {
    dhcp_leases: ["beta", "alpha"].map((hostname, i) => ({ expires: 3600, hostname, interface: "br-lan", ipaddr: `192.0.2.1${i}`, macaddr: `00:11:22:33:44:5${i}` })),
    dhcp6_leases: [],
  });
  const frame = await h.start();
  const shown = () =>
    frame.$$eval(".table.leases .tr:not(.table-titles)", (rows) =>
      rows.map((row) => {
        const cell = (name) => row.querySelector(`[data-luci-rs-lease="${name}"]`);
        const box = (el) => el.getBoundingClientRect();
        const host = cell("host");
        const button = row.querySelector("button");
        return {
          host: host && host.textContent,
          title: host && host.dataset.title,
          button: button.textContent,
          together: Boolean(host) && box(button).top < box(host).bottom && box(cell("ipv4")).top > box(host).top,
        };
      })
    );
  const lease = (host, title = own.Hostname) => ({ host, title, button: own["Reserve IP"], together: true });
  await h.until(async () => (await shown()).length === 2, "the leases are shown");
  assert.deepEqual(await shown(), [lease("beta"), lease("alpha")]);

  // Sorted in a wide window, the list takes its column names from the head of
  // the table as it is drawn there: in capitals. Then the phone is turned.
  await h.page.setViewportSize({ width: 1000, height: 700 });
  await frame.click(`.table.leases .th:text-is("${own.Hostname}")`);
  await h.page.setViewportSize(PHONE);
  assert.deepEqual(await shown(), [lease("alpha", own.Hostname.toUpperCase()), lease("beta", own.Hostname.toUpperCase())]);
});

for (const width of WIDTHS) {
  browserTest(`the button of a lease stays on the first line in every language of LuCI, ${width} px`, { skip: noFeed, viewport: phone(width) }, async (h) => {
    const frame = await h.start("admin/system/flash");
    const languages = fs.readdirSync(PO).filter((l) => fs.existsSync(path.join(PO, l, "base.po")));
    assert.ok(languages.length > 30);
    for (const language of languages) {
      const button = feedCatalog(language, ["Reserve IP"])["Reserve IP"];
      if (!button) continue;
      await h.setView(frame, leaseList("en", button));
      const { lines, overflow } = await leaseLines(frame);
      assert.deepEqual([overflow, ...lines.map((lease) => lease[0])], [0, FIRST_LINE, FIRST_LINE], `${language}: ${button}`);
    }
  });
}

const FILTERED = `'use strict';
'require view';
'require form';
return view.extend({
  render: function () {
    var m = new form.JSONMap({ rule: [ { name: 'allow-dhcp' }, { name: 'allow-ping' } ].map(function (r) { return Object.assign(r, { proto: 'udp', target: 'ACCEPT' }); }) });
    var s = m.section(form.TableSection, 'rule', 'Rules');
    s.anonymous = true;
    s.addremove = true;
    s.filterrow = true;
    s.option(form.DummyValue, 'name', 'Name');
    s.option(form.DummyValue, 'proto', 'Protocol');
    s.option(form.DummyValue, 'target', 'Action');
    return m.render();
  }
});
`;

browserTest("R3-S13 the filter row of a table shows on a phone only while a filter is set", { luci: true, viewport: DESKTOP }, async (h) => {
  h.gw.view("system/flash", FILTERED);
  h.gw.rpc("uci", "get", { values: { main: { ".type": "core", ".name": "main", tablefilters: "1" } } });
  const frame = await h.start("admin/system/flash");
  const FIELD = ".cbi-section-table-filter input";
  const rows = () => frame.$$eval(".cbi-section-table-row", (list) => list.filter((r) => r.offsetHeight).map((r) => r.querySelector(".td").textContent.trim()));
  const turn = (size) => h.page.setViewportSize(size);

  assert.equal(await h.visible(FIELD, frame), true, "in a wide window");
  await turn(PHONE);
  assert.equal(await h.visible(FIELD, frame), false, "no filter is set");
  await turn(DESKTOP);
  await frame.fill(FIELD, "ping");
  await frame.evaluate(() => document.activeElement.blur());
  await turn(PHONE);
  assert.deepEqual(await rows(), ["allow-ping"]);
  assert.equal(await h.visible(FIELD, frame), true, "what hides the other rows is shown");
  assert.equal(await frame.$eval(".cbi-section", (card) => card.scrollWidth - card.clientWidth), 0);
  await frame.click(".cbi-section-table-filter button");
  assert.deepEqual(await rows(), ["allow-dhcp", "allow-ping"]);
  assert.equal(await h.visible(FIELD, frame), false);
});

// The body of the dialog before flashing, as LuCI's flash.js builds it.
const FLASH_DIALOG = `'use strict';
'require view';
'require ui';
return view.extend({
  render: function () {
    var box = function (cls, text) { return E('p', {}, E('label', { 'class': cls }, [ E('input', { 'type': 'checkbox' }), ' ', text ].concat(cls === 'btn' ? [] : [ E('br'), E('br'), 'Select this to flash the image even if the image format check fails. Use only if you are sure that the firmware is correct and meant for your device!' ]))); };
    ui.showModal('Flash image?', [
      box('btn', 'Keep settings and retain the current configuration'),
      box('btn', 'Include in backup a list of current installed packages at /etc/backup/installed_packages.txt'),
      box('btn alert-message danger', 'Force upgrade')
    ]);
    return E('p', {}, 'here');
  }
});
`;

for (const viewport of [DESKTOP, PHONE]) {
  browserTest(`the check boxes of a dialog stay inside it at ${viewport.width} px`, { luci: true, viewport }, async (h) => {
    h.gw.view("system/flash", FLASH_DIALOG);
    h.gw.rpc("uci", "get", { values: {} });
    const frame = await h.start("admin/system/flash");
    const { inside, labels } = await frame.$eval("#modal_overlay .modal", (modal) => {
      const { left, right } = modal.getBoundingClientRect();
      const labels = Array.from(modal.querySelectorAll("label.btn"), (l) => {
        const range = document.createRange();
        range.selectNodeContents(l);
        return [l.getBoundingClientRect(), range.getBoundingClientRect()].flatMap((r) => [r.left, r.right]);
      });
      return { inside: [left, right], labels };
    });
    assert.equal(labels.length, 3);
    for (const edges of labels) for (const x of edges) assert.ok(x >= inside[0] && x <= inside[1], `${x} is outside ${inside}`);
  });
}
