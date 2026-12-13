// Construction du DOM sans innerHTML : tout texte venant du serveur (et donc des équipements) est inséré
// comme texte, jamais interprété. Les SVG d'icônes viennent uniquement de icons.js (constantes du code).
import { FACE, ICONS } from "./icons.js";

const SVGNS = "http://www.w3.org/2000/svg";

export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  add(el, kids);
  return el;
}

function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

export function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const parser = new DOMParser();
function fromTrusted(markup, viewBox, size, strokeWidth) {
  // markup = constante de icons.js (jamais une donnée reçue)
  const doc = parser.parseFromString(`<svg xmlns="${SVGNS}">${markup}</svg>`, "image/svg+xml");
  const svg = s("svg", { width: size, height: size, viewBox, fill: "none", stroke: "currentColor", "stroke-width": strokeWidth,
                         "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", class: "icon" });
  for (const n of [...doc.documentElement.childNodes]) svg.append(document.importNode(n, true));
  return svg;
}

export function icon(name, size = 18) {
  if (name === "face") return fromTrusted(FACE, "0 0 48 48", size, 3.4);
  return fromTrusted(ICONS[name] || ICONS.unk, "0 0 24 24", size, 2);
}

export function faceHero(scanning = false) {
  const svg = fromTrusted(FACE, "0 0 48 48", 64, 3);
  if (scanning) svg.append(s("line", { x1: 8, x2: 40, y1: 24, y2: 24, class: "scanline", "stroke-width": 2 }));
  return h("div", { class: "face-hero" + (scanning ? " scan" : "") }, svg);
}

export function clear(el, ...kids) { el.replaceChildren(); add(el, kids); return el; }

// ---------------------------------------------------------------- formats (français)
const dtf = new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "short" });
const rtf = new Intl.RelativeTimeFormat("fr", { numeric: "auto" });
export const fmt = {
  date: (iso) => (iso ? dtf.format(new Date(iso)) : "—"),
  ago(iso) {
    if (!iso) return "jamais";
    const s = (new Date(iso) - Date.now()) / 1000;
    for (const [u, n] of [["day", 86400], ["hour", 3600], ["minute", 60]]) if (Math.abs(s) >= n) return rtf.format(Math.round(s / n), u);
    return "à l'instant";
  },
  num: (n, d = 0) => (n === null || n === undefined ? "—" : Number(n).toLocaleString("fr-FR", { maximumFractionDigits: d })),
  bps(b) {
    if (b === null || b === undefined) return "—";
    const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]; let i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return `${b.toLocaleString("fr-FR", { maximumFractionDigits: b < 10 ? 1 : 0 })} ${u[i]}`;
  },
};

// ---------------------------------------------------------------- petits composants
export const tag = (text, kind = "") => h("span", { class: `tag ${kind}` }, text);
export const stateTag = (st) => ({ up: tag("En ligne", "ok"), down: tag("Hors ligne", "bad") }[st] || tag("Inconnu"));
export const sevTag = (sev) => ({ crit: tag("Critique", "bad"), maj: tag("Majeure", "warn"), min: tag("Mineure", "info"),
                                  info: tag("Info") }[sev] || tag(sev));

export function card(title, body, actions = null, cls = "") {
  return h("section", { class: `card ${cls}` },
    title || actions ? h("div", { class: "card-head" }, title ? h("h2", {}, title) : h("span"), actions) : null, body);
}

export function table(cols, rows, { onRow, empty = "Rien à afficher." } = {}) {
  if (!rows.length) return h("div", { class: "empty" }, empty);
  return h("div", { class: "table-wrap" }, h("table", { class: "t" },
    h("thead", {}, h("tr", {}, cols.map((c) => h("th", { class: c.cls || "", scope: "col" }, c.label)))),
    h("tbody", {}, rows.map((r) => h("tr", { class: onRow ? "click" : "", tabindex: onRow ? 0 : null,
      onclick: onRow ? () => onRow(r) : null, onkeydown: onRow ? (e) => e.key === "Enter" && onRow(r) : null },
      cols.map((c) => h("td", { class: c.cls || "" }, c.cell(r))))))));
}

export function kpi(label, value, hint, ic, cls = "") {
  return h("div", { class: "card kpi" }, h("div", { class: "label" }, ic ? icon(ic, 16) : null, label),
    h("div", { class: `value ${cls}` }, value), hint ? h("div", { class: "hint" }, hint) : null);
}

export function field(label, input, help) {
  return h("label", { class: "field" }, h("span", {}, label), input, help ? h("span", { class: "help" }, help) : null);
}

export function note(text, kind = "", ic = "bang") {
  return h("div", { class: `note ${kind}`, role: kind === "bad" ? "alert" : null }, icon(ic, 18), h("div", {}, text));
}

export function toast(message, kind = "") {
  let box = document.querySelector(".toasts");
  if (!box) { box = h("div", { class: "toasts", role: "status", "aria-live": "polite" }); document.body.append(box); }
  const t = h("div", { class: `toast ${kind}` }, icon(kind === "bad" ? "bang" : "check", 18), h("div", {}, message));
  box.append(t);
  setTimeout(() => t.remove(), kind === "bad" ? 9000 : 5000);
}

export function dialog(build, { wide = false } = {}) {
  // build(close) -> contenu ; renvoie une promesse résolue à la fermeture (valeur passée à close)
  return new Promise((resolve) => {
    const d = h("dialog", { class: wide ? "wide" : "" });
    const close = (v) => { d.close(); d.remove(); resolve(v); };
    d.addEventListener("cancel", (e) => { e.preventDefault(); close(undefined); });
    d.append(h("div", { class: "dlg" }, build(close)));
    document.body.append(d);
    d.showModal();
  });
}

export function confirmDialog(title, text, { ok = "Confirmer", danger = false } = {}) {
  return dialog((close) => [h("h2", {}, title), h("p", { class: "muted" }, text),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close(false) }, "Annuler"),
      h("button", { class: `btn ${danger ? "danger" : "primary"}`, onclick: () => close(true) }, ok))]);
}

export function busy(btn, promise) {
  btn.disabled = true;
  const old = [...btn.childNodes];
  btn.replaceChildren(h("span", { class: "spin", "aria-hidden": "true" }), "Patientez…");
  return promise.finally(() => { btn.disabled = false; btn.replaceChildren(...old); });
}
