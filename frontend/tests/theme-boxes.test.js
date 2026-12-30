"use strict";
/* The box of an interface or port with a description (.ifacebox-descr), markup
 * as view/network/interfaces.js and view/status/include/29_ports.js write it. */
const { DESKTOP, PHONE, assert, browserTest } = require("./lib/harness");

const PEERS = Array.from({ length: 7 }, (_, i) => `Peer number ${i + 1}`).join(", ");
const zone = (rgb) => `--zone-color-rgb:${rgb}; background-color:rgb(var(--zone-color-rgb))`;
const body = `<div class="ifacebox-body"><small>device</small></div>`;
const iface = (id, rgb, descr) => `<div class="tr cbi-section-table-row"><div class="td cbi-value-field"><div class="ifacebox" id="${id}">
  <div class="ifacebox-head" style="${zone(rgb)}"><strong>${id}</strong>${descr ? `<span class="ifacebox-descr">${descr}</span>` : ""}</div>${body}</div></div>
  <div class="td cbi-value-field">Protocol: WireGuard VPN</div></div>`;
// The colours of LuCI: "lan", no zone, and the darkest that derive_color() gives.
const INTERFACES = `<div class="table cbi-section-table">${iface("lan", "144, 240, 144", "Home")}${iface("opt5", "128, 128, 254", PEERS)}${iface("plain", "238, 238, 238", "")}</div>`;
const PORT = `<div class="ifacebox" id="eth0" style="margin:.25em;min-width:70px;max-width:100px"><div class="ifacebox-head" style="font-weight:bold">eth0</div>
  <div class="ifacebox-head ifacebox-descr">Uplink to the switch in the cellar</div>${body}<div class="ifacebox-head">zones</div>${body}</div>`;

/** Name and description of a box as they are drawn. */
const look = (frame, id) =>
  frame.$eval(`#${id}`, (box) => {
    const luminance = (color) => {
      const [r, g, b] = color.match(/[\d.]+/g).map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const descr = box.querySelector(".ifacebox-descr");
    const width = box.getBoundingClientRect().width;
    if (!descr) return { width };
    const name = box.querySelector("strong") || box.firstElementChild;
    const style = getComputedStyle(descr);
    const head = getComputedStyle(descr.closest(".ifacebox-head"));
    const [light, dark] = [luminance(style.color), luminance(head.backgroundColor)].sort((a, b) => b - a);
    return {
      width,
      below: descr.getBoundingClientRect().top >= name.getBoundingClientRect().bottom - 1,
      oneLine: descr.clientHeight < 2 * parseFloat(style.fontSize),
      cut: descr.scrollWidth > descr.clientWidth && style.textOverflow === "ellipsis" && style.overflow === "hidden",
      smaller: parseFloat(style.fontSize) < parseFloat(getComputedStyle(name).fontSize),
      weight: style.fontWeight,
      contrast: Number(style.opacity) === 1 ? (light + 0.05) / (dark + 0.05) : 0,
    };
  });

for (const [name, viewport] of [["wide screen", DESKTOP], ["phone", PHONE]]) {
  browserTest(`the description of an interface is a line below its name: ${name}`, { viewport }, async (h) => {
    const frame = await h.start("admin/system/flash");
    await h.setView(frame, INTERFACES + PORT);
    for (const [id, cut] of [["lan", false], ["opt5", true], ["eth0", true]]) {
      const { width, contrast, ...rest } = await look(frame, id);
      assert.deepEqual(rest, { below: true, oneLine: true, cut, smaller: true, weight: "400" }, id);
      assert.ok(width <= 190, `${id} is ${width} px wide`);
      assert.ok(contrast >= 4.5, `${id}: contrast ${contrast.toFixed(1)}`);
    }
    assert.equal((await look(frame, "plain")).width, 96);
  });
}
