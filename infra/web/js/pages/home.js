// Accueil : l'essentiel des trois modules en un écran, selon les droits de la personne connectée.
import { get, session } from "../api.js";
import { card, fmt, h, icon, kpi, note, sevTag, table } from "../dom.js";
import { head } from "./reseau.js";

export async function homePage(main) {
  const me = session.me;
  const net = session.can("net:read"), bak = session.can("bak:read");
  const [ov, alerts, dets, bov, devs] = await Promise.all([
    net ? get("/reseau/overview") : null, net ? get("/reseau/alerts") : [], net ? get("/reseau/detections") : [],
    bak ? get("/sauvegardes/overview") : null, bak ? get("/sauvegardes/devices") : []]);
  const hello = (me.display_name || me.email.split("@")[0]).split(/[ .]/)[0];
  const urgent = [...alerts.map((a) => ({ sev: a.severity, text: a.message, at: a.opened_at, href: "#/reseau/alertes" })),
                  ...dets.map((d) => ({ sev: d.severity, text: `${d.summary}${d.switch ? ` · ${d.switch} ${d.port}` : ""}`, at: d.last_seen, href: "#/reseau/alertes" }))]
    .sort((a, b) => ({ crit: 0, maj: 1, min: 2, info: 3 }[a.sev] - { crit: 0, maj: 1, min: 2, info: 3 }[b.sev]));
  const proofs = me.amr.filter((m) => !(m === "otp" && me.amr.includes("totp")))
    .map((m) => ({ pwd: "mot de passe", otp: "code e-mail", totp: "code de l'application", webauthn: "visage", recovery: "code de secours" }[m] || m));
  main.append(head(`Bonjour ${hello}`, `Connecté avec : ${proofs.join(" + ")}.`),
    h("div", { class: "grid g4" },
      net ? kpi("Équipements en ligne", `${ov.up} / ${ov.devices}`, ov.down ? `${ov.down} hors ligne` : "Tous joignables", "server", ov.down ? "bad" : "ok") : null,
      net ? kpi("À traiter", String(urgent.length), urgent.filter((u) => u.sev === "crit").length ? `${urgent.filter((u) => u.sev === "crit").length} critique(s)` : "Rien de critique", "bell", urgent.some((u) => u.sev === "crit") ? "bad" : "") : null,
      bak ? kpi("Configurations sauvegardées", `${bov.backed_up} / ${bov.devices}`, bov.errors ? `${bov.errors} en échec` : "À jour", "save", bov.errors ? "warn" : "ok") : null,
      bak ? kpi("Non conformes", String(bov.non_compliant), "Règles de sécurité non respectées", "check", bov.non_compliant ? "warn" : "ok") : null),
    h("div", { class: "grid g21" },
      net ? card("À traiter maintenant", urgent.length ? h("ul", { class: "timeline" }, urgent.slice(0, 8).map((u) =>
        h("li", {}, sevTag(u.sev), h("div", {}, h("a", { href: u.href, class: "strong" }, u.text), h("div", { class: "muted small" }, fmt.ago(u.at)))))) :
        h("div", { class: "empty" }, icon("check", 22), h("p", {}, "Rien à traiter. Tout va bien."))) : h("span"),
      h("div", { class: "stack" },
        card("Votre sécurité", h("div", { class: "stack" },
          me.passkeys.length ? note(`${me.passkeys.length} visage(s) enregistré(s) sur vos appareils.`, "ok", "face") : note("Aucun visage enregistré.", "warn", "face"),
          h("a", { class: "btn", href: "#/compte" }, icon("face", 16), "Mon compte, mes sessions"))),
        bak ? card("Sauvegardes à surveiller", table([
          { label: "Équipement", cell: (d) => h("a", { href: `#/sauvegardes/equipement/${d.id}` }, d.name) },
          { label: "État", cell: (d) => d.error ? h("span", { class: "warn small" }, d.error) : h("span", { class: "warn small" }, `${d.last.compliance.failed.length} règle(s)`) },
        ], devs.filter((d) => d.error || d.last?.compliance?.failed?.length), { empty: "Tout est sauvegardé et conforme." }), null, "flush") : null)));
}
