// Alertes (pannes, latence, boucles) et détections de la sonde (nouvel appareil, usurpation ARP, DHCP pirate).
import { get, post, session } from "../api.js";
import { onLive } from "../app.js";
import { busy, card, fmt, h, icon, note, sevTag, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const KIND = { down: "Panne", latency: "Latence", loop: "Boucle", new_device: "Nouvel appareil", arp_spoof: "Usurpation ARP", rogue_dhcp: "DHCP pirate" };

export async function netAlerts(main) {
  const box = h("div", { class: "stack" });
  const seg = h("div", { class: "seg", role: "group", "aria-label": "Afficher" });
  let mode = "open";
  for (const [k, l] of [["open", "À traiter"], ["all", "Historique"]]) {
    seg.append(h("button", { type: "button", "aria-pressed": k === mode ? "true" : "false", onclick: (e) => {
      mode = k; for (const b of seg.children) b.setAttribute("aria-pressed", b === e.currentTarget ? "true" : "false"); draw();
    } }, l));
  }
  async function draw() {
    const [alerts, dets] = await Promise.all([get(`/reseau/alerts?open_only=${mode === "open"}`), get(`/reseau/detections?state=${mode === "open" ? "open" : "all"}`)]);
    const canAck = session.can("net:alerts:ack"), canConf = session.can("net:config");
    box.replaceChildren(
      card("Équipements", table([
        { label: "Gravité", cell: (a) => sevTag(a.severity) },
        { label: "Type", cell: (a) => KIND[a.kind] || a.kind, cls: "hide-m" },
        { label: "Message", cell: (a) => h("span", { class: "strong" }, a.message) },
        { label: "Depuis", cell: (a) => h("span", { title: fmt.date(a.opened_at) }, fmt.ago(a.opened_at)) },
        { label: "État", cell: (a) => a.closed_at ? tag("Refermée", "ok") : a.acked_by ? h("span", { class: "small" }, "Prise en charge par ", a.acked_by) :
            canAck ? h("button", { class: "btn small", onclick: async (e) => { await busy(e.currentTarget, post(`/reseau/alerts/${a.id}/ack`)); draw(); } }, "Je m'en occupe") : tag("Ouverte", "bad") },
      ], alerts, { empty: "Aucune alerte." }), null, "flush"),
      card("Sonde passive", table([
        { label: "Gravité", cell: (d) => sevTag(d.severity) },
        { label: "Détection", cell: (d) => h("div", {}, h("div", { class: "strong" }, d.summary), h("div", { class: "muted small" }, d.advice)) },
        { label: "Où", cell: (d) => d.switch ? h("span", {}, d.switch, h("br"), h("span", { class: "mono small" }, `prise ${d.port}`)) : h("span", { class: "faint" }, "inconnu") },
        { label: "Vu", cell: (d) => h("span", {}, fmt.ago(d.last_seen), d.count > 1 ? h("span", { class: "muted small" }, ` · ${d.count} fois`) : "") , cls: "hide-m" },
        { label: "", cell: (d) => d.status !== "open" ? tag(d.status === "known" ? "Connu" : "Prise en charge", "ok") : h("div", { class: "row" },
            canAck ? h("button", { class: "btn small", onclick: async (e) => { await busy(e.currentTarget, post(`/reseau/detections/${d.id}/ack`)); draw(); } }, "Je m'en occupe") : null,
            canConf && d.kind === "new_device" ? h("button", { class: "btn small", onclick: async () => {
              try { await post(`/reseau/detections/${d.id}/known`, {}, { stepup: `detection:${d.id}`, why: `déclarer ${d.mac} comme connu` }); toast("Appareil déclaré connu.", "ok"); draw(); }
              catch (err) { toast(err.message, "bad"); } } }, icon("face", 14), "C'est un appareil connu") : null) },
      ], dets, { empty: "Rien de suspect." }), null, "flush"));
  }
  await draw();
  main.append(head("Alertes", "Pannes, latence, boucles et ce que repère la sonde passive (ARP, DHCP).", seg),
    note("Une usurpation ARP ou un serveur DHCP pirate ne peut pas être « marqué connu » : débranchez l'appareil à la prise indiquée.", "", "shield"),
    h("div", { class: "stack" }, box));
  return onLive((ev) => { if (["alert", "alert_closed", "detection"].includes(ev.type)) draw(); });
}
