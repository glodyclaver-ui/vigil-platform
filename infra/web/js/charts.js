// Courbes : une seule échelle par graphique, traits de 2 px, réticule + info-bulle au survol,
// légende dès 2 séries, tableau des valeurs pour les lecteurs d'écran.
import { h, s } from "./dom.js";

export function lineChart(series, { height = 180, format = (v) => v, label = "" } = {}) {
  // series = [{name, cls:"s1"|"s2", points:[{t, v}]}]
  const W = 720, H = height, L = 52, R = 12, T = 12, B = 26;
  const all = series.flatMap((x) => x.points.filter((p) => p.v !== null && p.v !== undefined));
  const box = h("div", { class: "chart" });
  if (all.length < 2) { box.append(h("div", { class: "empty" }, "Pas encore assez de mesures.")); return box; }
  const t0 = Math.min(...all.map((p) => p.t)), t1 = Math.max(...all.map((p) => p.t));
  let vmax = Math.max(...all.map((p) => p.v)) * 1.15 || 1;
  const step = niceStep(vmax / 4); vmax = Math.ceil(vmax / step) * step;
  const x = (t) => L + ((t - t0) / (t1 - t0 || 1)) * (W - L - R);
  const y = (v) => T + (1 - v / vmax) * (H - T - B);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  for (let v = 0; v <= vmax + 1e-9; v += step) {
    svg.append(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "grid-line", "stroke-width": 1 }),
               s("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, format(v)));
  }
  for (const frac of [0, 0.5, 1]) {
    const t = t0 + (t1 - t0) * frac;
    svg.append(s("text", { x: x(t), y: H - 6, "text-anchor": frac === 0 ? "start" : frac === 1 ? "end" : "middle" },
      new Date(t * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" })));
  }
  for (const se of series) {
    const pts = se.points.filter((p) => p.v !== null && p.v !== undefined).map((p) => `${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`);
    svg.append(s("polyline", { points: pts.join(" "), fill: "none", class: se.cls, "stroke-width": 2, "stroke-linejoin": "round" }));
  }
  // réticule
  const cross = s("line", { y1: T, y2: H - B, class: "grid-line", "stroke-width": 1, visibility: "hidden" });
  const tip = s("text", { y: T + 12, class: "tip", visibility: "hidden" });
  const dots = series.map((se) => s("circle", { r: 4, class: se.cls, fill: "currentColor", "stroke-width": 2, visibility: "hidden" }));
  svg.append(cross, ...dots, tip);
  const hit = s("rect", { x: L, y: T, width: W - L - R, height: H - T - B, fill: "transparent" });
  hit.addEventListener("pointermove", (ev) => {
    const r = svg.getBoundingClientRect();
    const tx = t0 + ((ev.clientX - r.left) / r.width * W - L) / (W - L - R) * (t1 - t0);
    const parts = [];
    series.forEach((se, i) => {
      const p = se.points.reduce((a, b) => (Math.abs(b.t - tx) < Math.abs(a.t - tx) ? b : a));
      if (p.v === null || p.v === undefined) { dots[i].setAttribute("visibility", "hidden"); return; }
      dots[i].setAttribute("cx", x(p.t)); dots[i].setAttribute("cy", y(p.v)); dots[i].setAttribute("visibility", "visible");
      parts.push(`${series.length > 1 ? se.name + " " : ""}${format(p.v)}`);
      cross.setAttribute("x1", x(p.t)); cross.setAttribute("x2", x(p.t));
    });
    const time = new Date(tx * 1000).toLocaleTimeString("fr-FR");
    tip.textContent = `${time} · ${parts.join(" · ")}`;
    const tx2 = Math.min(Math.max(Number(cross.getAttribute("x1")) + 8, L), W - R - 260);
    tip.setAttribute("x", tx2);
    for (const el of [cross, tip]) el.setAttribute("visibility", "visible");
  });
  hit.addEventListener("pointerleave", () => { for (const el of [cross, tip, ...dots]) el.setAttribute("visibility", "hidden"); });
  svg.append(hit);
  box.append(svg);
  if (series.length > 1) box.append(h("div", { class: "legend" }, series.map((se) => h("span", {}, h("i", { class: se.cls }), se.name))));
  const last = series.map((se) => `${se.name} : ${format(se.points.at(-1)?.v ?? 0)}`).join(", ");
  box.append(h("p", { class: "sr" }, `${label}. Dernière valeur : ${last}.`));
  return box;
}

function niceStep(raw) {
  const p = 10 ** Math.floor(Math.log10(raw || 1));
  for (const m of [1, 2, 2.5, 5, 10]) if (raw <= m * p) return m * p;
  return 10 * p;
}

export function spark(values, cls = "s1") {
  const W = 96, H = 28;
  const v = values.filter((x) => x !== null && x !== undefined);
  if (v.length < 2) return h("span", { class: "faint" }, "—");
  const lo = Math.min(...v), hi = Math.max(...v);
  const pts = v.map((val, i) => `${(i * (W - 4)) / (v.length - 1) + 2},${H - 3 - ((val - lo) / (hi - lo || 1)) * (H - 6)}`);
  return h("span", { class: "chart" }, s("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true" },
    s("polyline", { points: pts.join(" "), fill: "none", class: cls, "stroke-width": 2 })));
}
