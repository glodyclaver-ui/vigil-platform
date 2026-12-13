// Topologie : carte dessinée par niveaux depuis l'équipement le plus relié ; cartes passées et comparaison ;
// découverte par rebond (LLDP + CDP) avec import des nouveaux équipements après confirmation des empreintes.
import { api, get, post, session } from "../api.js";
import { onLive } from "../app.js";
import { busy, card, clear, dialog, fmt, h, icon, note, s, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const STATUS = { new: ["Nouveau", "warn"], addr_missing: ["Sans adresse", "info"], out_of_range: ["Hors plage", "bad"],
                 unreachable: ["Injoignable", "bad"], known: ["Déjà inscrit", "ok"], seed: ["Départ", "ok"] };

function layout(topo) {
  const adj = new Map(topo.nodes.map((n) => [n.id, new Set()]));
  for (const l of topo.links) { adj.get(l.a)?.add(l.b); adj.get(l.b)?.add(l.a); }
  const root = [...topo.nodes].filter((n) => n.inventory).sort((a, b) => adj.get(b.id).size - adj.get(a.id).size)[0] || topo.nodes[0];
  const level = new Map(root ? [[root.id, 0]] : []); const queue = root ? [root.id] : [];
  while (queue.length) { const id = queue.shift(); for (const n of adj.get(id) || []) if (!level.has(n)) { level.set(n, level.get(id) + 1); queue.push(n); } }
  let maxL = Math.max(0, ...level.values());
  for (const n of topo.nodes) if (!level.has(n.id)) level.set(n.id, ++maxL);   // nœuds isolés : rangée à part
  const rows = [];
  for (const n of topo.nodes) (rows[level.get(n.id)] ||= []).push(n);
  const NW = 150, NH = 54, GX = 36, GY = 86;
  const W = Math.max(...rows.map((r) => r?.length || 0)) * (NW + GX) + GX;
  const pos = new Map();
  rows.forEach((r, i) => r?.forEach((n, j) => {
    const x0 = (W - r.length * (NW + GX) + GX) / 2;
    pos.set(n.id, { x: x0 + j * (NW + GX), y: 24 + i * (NH + GY) });
  }));
  return { pos, W: Math.max(W, 600), H: 24 + rows.length * (NH + GY), NW, NH };
}

function drawMap(topo, { added = new Set() } = {}) {
  if (!topo.nodes.length) return h("div", { class: "empty" }, "Aucun équipement à dessiner.");
  const { pos, W, H, NW, NH } = layout(topo);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `Carte du réseau : ${topo.nodes.length} équipements, ${topo.links.length} liens` });
  for (const l of topo.links) {
    const a = pos.get(l.a), b = pos.get(l.b); if (!a || !b) continue;
    const key = [l.a, l.b].sort().join("|");
    const x1 = a.x + NW / 2, y1 = a.y + NH, x2 = b.x + NW / 2, y2 = b.y;
    const at = (t) => [x1 + (x2 - x1) * t, y1 + (y2 - y1) * t];       // étiquettes posées le long du lien
    const [ax, ay] = at(0.28), [bx, by] = at(0.78);
    svg.append(s("line", { x1, y1, x2, y2, class: `link ${l.state === "down" ? "down" : ""} ${added.has(key) ? "added" : ""}` }),
      s("text", { x: ax + 6, y: ay + 4, class: "port" }, l.a_port || ""),
      s("text", { x: bx + 6, y: by + 4, class: "port" }, l.b_port || ""));
  }
  for (const n of topo.nodes) {
    const p = pos.get(n.id);
    const cls = n.inventory ? (n.state === "down" ? "down" : n.state === "up" ? "up" : "") : (n.state === "new" ? "new" : "unknown");
    const g = s("g", { class: `node ${cls}`, transform: `translate(${p.x},${p.y})`, tabindex: n.inventory ? 0 : null });
    g.append(s("rect", { width: NW, height: NH, rx: 12 }),
      s("text", { x: 12, y: 22, class: "name" }, n.name.length > 18 ? n.name.slice(0, 17) + "…" : n.name),
      s("text", { x: 12, y: 40 }, n.inventory ? (n.ip || "") : `${STATUS[n.state]?.[0] || n.state}${n.protocol === "cdp" ? " · CDP" : ""}`));
    if (n.inventory) {
      g.addEventListener("click", () => (location.hash = `#/reseau/equipement/${n.id}`));
      g.addEventListener("keydown", (e) => e.key === "Enter" && (location.hash = `#/reseau/equipement/${n.id}`));
    }
    svg.append(g);
  }
  return h("div", { class: "topo" }, svg);
}

export async function netTopology(main) {
  const [topo, snaps, devices] = await Promise.all([get("/reseau/topology"), get("/reseau/topology/snapshots"), get("/reseau/devices")]);
  const mapBox = h("div"), diffBox = h("div");
  mapBox.append(drawMap(topo));
  const pick = h("select", { "aria-label": "Comparer avec la carte du…" }, h("option", { value: "" }, "Comparer avec…"),
    snaps.slice(1).map((x) => h("option", { value: x.id }, `${fmt.date(x.at)} · ${x.kind} · ${x.nodes} équipements`)));
  pick.addEventListener("change", async () => {
    if (!pick.value) { mapBox.replaceChildren(drawMap(topo)); diffBox.replaceChildren(); return; }
    const d = await get(`/reseau/topology/diff?since=${pick.value}`);
    const addedKeys = new Set();
    const byName = new Map(topo.nodes.map((n) => [n.name, n.id]));
    for (const l of d.links_added) { const [a, b] = l.between.map((x) => byName.get(x)); if (a && b) addedKeys.add([a, b].sort().join("|")); }
    mapBox.replaceChildren(drawMap(topo, { added: addedKeys }));
    const li = (txt) => h("li", {}, txt);
    diffBox.replaceChildren(card(`Changements depuis le ${fmt.date(d.from.at)}`, h("div", { class: "grid g2" },
      h("div", {}, h("h3", {}, "Équipements"), h("ul", {}, d.devices_added.map((x) => li(`+ ${x.name} (${x.ip || "sans adresse"})`)),
        d.devices_removed.map((x) => li(`− ${x.name}`)), !d.devices_added.length && !d.devices_removed.length ? li("Aucun changement") : null)),
      h("div", {}, h("h3", {}, "Liens"), h("ul", {}, d.links_added.map((x) => li(`+ ${x.between.join(" — ")}`)),
        d.links_removed.map((x) => li(`− ${x.between.join(" — ")}`)),
        d.links_moved.map((x) => li(`↔ ${x.between.join(" — ")} : ${Object.entries(x.before).map(([k, v]) => `${k} ${v}`).join(", ")} → ${Object.entries(x.after).map(([k, v]) => `${k} ${v}`).join(", ")}`)),
        !d.links_added.length && !d.links_removed.length && !d.links_moved.length ? li("Aucun changement") : null)))));
  });
  const can = session.can("net:config");
  main.append(head("Topologie", topo.at ? `Carte du ${fmt.date(topo.at)} · relue toutes les 10 minutes (équipements inscrits seulement).` : "Aucune carte pour l'instant.",
      pick,
      can ? h("button", { class: "btn", onclick: async (e) => { await busy(e.currentTarget, post("/reseau/topology/refresh")); toast("Relecture lancée ; la carte se met à jour dans quelques secondes.", "ok"); } }, icon("restore", 16), "Relire") : null,
      can ? h("button", { class: "btn primary", onclick: () => discover(devices) }, icon("radar", 16), "Découvrir le réseau") : null),
    h("div", { class: "legend" }, h("span", {}, tag("En ligne", "ok")), h("span", {}, tag("Hors ligne", "bad")), h("span", {}, tag("Pas inscrit", "warn")),
      h("span", {}, "Trait rouge pointillé : lien coupé ; trait épais : lien apparu depuis la carte comparée.")),
    h("div", { class: "stack" }, card(null, mapBox), diffBox));
  return onLive((ev) => { if (ev.type === "topology") toast("Nouvelle carte disponible : actualisez la page.", "ok"); });
}

async function discover(devices) {
  const seed = h("select", {}, devices.filter((d) => d.state === "up").map((d) => h("option", { value: d.id }, `${d.name} (${d.ip})`)));
  const depth = h("select", {}, [1, 2, 3].map((n) => h("option", { value: n, selected: n === 2 }, `${n} saut${n > 1 ? "s" : ""}`)));
  await dialog((close) => {
    const body = h("div", { class: "stack" },
      h("p", { class: "muted" }, "Vigil lit les voisins LLDP et CDP de l'équipement de départ, puis de proche en proche. Il n'interroge que les plages autorisées et n'ajoute rien sans votre accord."),
      h("div", { class: "form-row" }, h("label", { class: "field" }, h("span", {}, "Équipement de départ"), seed), h("label", { class: "field" }, h("span", {}, "Profondeur"), depth)),
      h("div", { class: "dlg-actions" }, h("button", { class: "btn primary", onclick: async (e) => {
        try { const d = await busy(e.currentTarget, post("/reseau/discoveries", { seed_device_id: seed.value, depth: Number(depth.value) })); follow(body, d.id, close); }
        catch (err) { toast(err.message, "bad"); }
      } }, icon("radar", 16), "Lancer")));
    return [h("h2", {}, "Découvrir le réseau"), body, h("div", { class: "dlg-actions" }, h("button", { class: "btn ghost", onclick: () => close() }, "Fermer"))];
  }, { wide: true });
  location.reload();
}

async function follow(box, id, close) {
  const prog = h("div", { class: "row muted" }, h("span", { class: "spin" }), "Exploration en cours…");
  const stop = h("button", { class: "btn small", onclick: () => api("DELETE", `/reseau/discoveries/${id}`).catch(() => {}) }, "Arrêter");
  clear(box, prog, stop);
  let d;
  for (;;) {
    d = await get(`/reseau/discoveries/${id}`);
    if (d.status === "done" || d.status === "failed" || d.status === "cancelled") break;
    prog.replaceChildren(h("span", { class: "spin" }), `Exploration : niveau ${d.progress.depth || 0}, ${d.progress.nodes || 0} équipement(s) trouvé(s)…`);
    await new Promise((r) => setTimeout(r, 1000));
  }
  stop.remove();
  if (d.status !== "done") { clear(box, note("Découverte interrompue.", "bad")); return; }
  const nodes = d.result.nodes.filter((n) => n.status !== "seed");
  const checks = new Map();
  const rows = table([
    { label: "", cell: (n) => { if (n.status !== "new" || !n.fingerprint) return ""; const c = h("input", { type: "checkbox", "aria-label": `Importer ${n.name}` }); checks.set(n.chassis, [c, n]); return c; } },
    { label: "Nom", cell: (n) => h("span", {}, h("span", { class: "strong" }, n.name), n.suspicious ? h("span", {}, " ", tag("Texte suspect", "bad")) : null) },
    { label: "Adresse", cell: (n) => h("span", { class: "mono" }, n.ip || "—") },
    { label: "Vu sur le port", cell: (n) => `${n.via?.local_port || "—"} (${(n.protocol || "lldp").toUpperCase()})`, cls: "hide-m" },
    { label: "Statut", cell: (n) => tag(...(STATUS[n.status] || [n.status])) },
    { label: "Empreinte SSH", cell: (n) => (n.fingerprint ? h("span", { class: "mono small" }, n.fingerprint) : "—"), cls: "hide-m" },
  ], nodes, { empty: "Aucun voisin trouvé." });
  const site = h("input", { placeholder: "Site (facultatif)", maxlength: 80 });
  const confirm = h("input", { type: "checkbox" });
  clear(box, note(`${nodes.length} voisin(s) trouvé(s). Seuls les nouveaux équipements joignables, dans les plages autorisées, peuvent être importés.`, "ok", "check"),
    rows, h("label", { class: "field" }, h("span", {}, "Site des équipements importés"), site),
    h("label", { class: "check" }, confirm, "J'ai comparé les empreintes SSH cochées avec celles des équipements."),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn primary", onclick: async (e) => {
      const sel = [...checks.values()].filter(([c]) => c.checked).map(([, n]) => n);
      if (!sel.length) { toast("Cochez au moins un équipement.", "bad"); return; }
      if (!confirm.checked) { toast("Confirmez les empreintes.", "bad"); return; }
      try {
        const r = await busy(e.currentTarget, post(`/reseau/discoveries/${id}/import`, { chassis: sel.map((n) => n.chassis),
          fingerprints: Object.fromEntries(sel.map((n) => [n.chassis, n.fingerprint])), site: site.value.trim() }, { stepup: `discovery:${id}`, why: `importer ${sel.length} équipement(s)` }));
        toast(`${r.created.length} équipement(s) ajouté(s).`, "ok"); close(true);
      } catch (err) { toast(err.message, "bad"); }
    } }, icon("face", 16), "Importer la sélection (code + visage)")));
}
