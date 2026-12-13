// Vigil Réseau : vue d'ensemble en direct, inventaire (ajout guidé), fiche équipement, réglages.
import { del, get, patch, post, put, session } from "../api.js";
import { onLive } from "../app.js";
import { lineChart, spark } from "../charts.js";
import { busy, card, clear, confirmDialog, dialog, field, fmt, h, icon, kpi, note, stateTag, table, tag, toast } from "../dom.js";

const KINDS = [["switch", "Switch"], ["routeur", "Routeur"], ["pare-feu", "Pare-feu"], ["wifi", "Borne Wi-Fi"], ["autre", "Autre"]];
const CRIT = [["basse", "Basse"], ["normale", "Normale"], ["critique", "Critique"]];
const select = (opts, value) => h("select", {}, opts.map(([v, l]) => h("option", { value: v, selected: v === value }, l)));
export const head = (title, sub, ...actions) => h("div", { class: "page-head" }, h("div", {}, h("h1", {}, title), sub ? h("p", { class: "sub" }, sub) : null),
  actions.length ? h("div", { class: "row" }, actions) : null);

// ---------------------------------------------------------------- vue d'ensemble
export async function netOverview(main) {
  const [ov, devices, alerts] = await Promise.all([get("/reseau/overview"), get("/reseau/devices"), get("/reseau/alerts")]);
  const series = Object.fromEntries(await Promise.all(devices.map(async (d) =>
    [d.id, (await get(`/reseau/devices/${d.id}/metrics?points=60`)).points])));
  const latCell = {}, stateCell = {}, sparkCell = {};
  const rows = devices.map((d) => {
    latCell[d.id] = h("span", {}, d.latency_ms !== null ? `${fmt.num(d.latency_ms, 1)} ms` : "—");
    stateCell[d.id] = h("span", {}, stateTag(d.state));
    sparkCell[d.id] = h("span", {}, spark(series[d.id].map((p) => p.lat)));
    return d;
  });
  const liveBadge = h("span", { class: "row small muted" }, h("span", { class: "live-dot" }), "En direct");
  main.append(head("Vue d'ensemble du réseau", "Relevé toutes les 5 secondes (ping et SNMPv3 chiffré).", liveBadge),
    h("div", { class: "grid g4" },
      kpi("Équipements en ligne", `${ov.up} / ${ov.devices}`, ov.down ? `${ov.down} hors ligne` : "Tous joignables", "server", ov.down ? "bad" : "ok"),
      kpi("Latence moyenne", ov.latency_avg_ms !== null ? `${fmt.num(ov.latency_avg_ms, 1)} ms` : "—", "Seuil d'alerte : 100 ms", "uptime"),
      kpi("Alertes ouvertes", String(Object.values(ov.alerts_open).reduce((a, b) => a + b, 0)),
          `${ov.alerts_open.crit || 0} critique(s)`, "bell", ov.alerts_open.crit ? "bad" : ""),
      kpi("État inconnu", String(ov.unknown), "Jamais relevés", "unk")),
    h("div", { class: "grid g21" },
      card("Équipements", table([
        { label: "Nom", cell: (d) => h("a", { href: `#/reseau/equipement/${d.id}`, class: "strong" }, d.name) },
        { label: "Adresse", cell: (d) => h("span", { class: "mono" }, d.ip), cls: "hide-m" },
        { label: "État", cell: (d) => stateCell[d.id] },
        { label: "Latence", cell: (d) => latCell[d.id], cls: "num" },
        { label: "5 dernières min.", cell: (d) => sparkCell[d.id], cls: "hide-m" },
      ], rows, { onRow: (d) => (location.hash = `#/reseau/equipement/${d.id}`) }), null, "flush"),
      card("Alertes ouvertes", alerts.length ? h("ul", { class: "timeline" }, alerts.slice(0, 8).map((a) =>
        h("li", {}, icon("bang", 16), h("div", {}, h("div", { class: "strong" }, a.message), h("div", { class: "muted small" }, fmt.ago(a.opened_at)))))) :
        h("div", { class: "empty" }, icon("check", 22), h("p", {}, "Aucune alerte ouverte.")),
        h("a", { href: "#/reseau/alertes", class: "small" }, "Toutes les alertes"))));
  return onLive((ev) => {
    if (ev.type !== "metrics" || !latCell[ev.device]) return;
    latCell[ev.device].replaceChildren(ev.lat !== null ? `${fmt.num(ev.lat, 1)} ms` : "—");
    stateCell[ev.device].replaceChildren(stateTag(ev.state));
    const pts = series[ev.device]; pts.push(ev); if (pts.length > 60) pts.shift();
    sparkCell[ev.device].replaceChildren(spark(pts.map((p) => p.lat)));
  });
}

// ---------------------------------------------------------------- fiche équipement
export async function netDevice(main, id) {
  const [d, m] = await Promise.all([get(`/reseau/devices/${id}`), get(`/reseau/devices/${id}/metrics?points=360`)]);
  const points = m.points;
  const latBox = h("div"), trafBox = h("div");
  const draw = () => {
    latBox.replaceChildren(lineChart([{ name: "Latence", cls: "s1", points: points.map((p) => ({ t: p.t, v: p.lat })) }],
      { format: (v) => `${fmt.num(v, 1)} ms`, label: `Latence de ${d.name}` }));
    trafBox.replaceChildren(lineChart([{ name: "Entrant", cls: "s1", points: points.map((p) => ({ t: p.t, v: p.rx })) },
                                       { name: "Sortant", cls: "s2", points: points.map((p) => ({ t: p.t, v: p.tx })) }],
      { format: fmt.bps, label: `Débit de ${d.name}` }));
  };
  draw();
  const can = session.can("net:config");
  main.append(h("div", { class: "crumbs" }, h("a", { href: "#/reseau/equipements" }, "Équipements"), " / ", d.name),
    head(d.name, `${d.ip} · ${d.site || "site non renseigné"}`, stateTag(d.state),
      can ? h("button", { class: "btn", onclick: () => editDevice(d) }, icon("sliders", 16), "Modifier") : null,
      session.can("bak:read") ? h("a", { class: "btn", href: `#/sauvegardes/equipement/${d.id}` }, icon("save", 16), "Sauvegardes") : null,
      can ? h("button", { class: "btn danger", onclick: () => removeDevice(d) }, icon("x", 16), "Retirer") : null),
    h("div", { class: "grid g21" },
      h("div", { class: "stack" }, card("Latence (30 dernières minutes)", latBox), card("Débit", trafBox)),
      card("Identité", h("dl", { class: "stack" },
        info("Type", KINDS.find((k) => k[0] === d.kind)?.[1] || d.kind), info("Criticité", d.criticality),
        info("Description (lue sur l'équipement)", d.sys_descr || "—"), info("Châssis", h("span", { class: "mono" }, d.chassis || "—")),
        info("Empreinte SSH confirmée", d.ssh_fingerprint ? h("span", { class: "mono small" }, d.ssh_fingerprint) :
          h("span", {}, tag("À confirmer", "warn"), " ", can ? h("button", { class: "btn small", onclick: () => confirmFp(d) }, "Confirmer") : null)),
        info("Dernière réponse", fmt.ago(d.last_seen))))));
  return onLive((ev) => {
    if (ev.type !== "metrics" || ev.device !== id) return;
    points.push(ev); if (points.length > 360) points.shift(); draw();
  });
}
const info = (k, v) => h("div", {}, h("dt", { class: "muted small" }, k), h("dd", { class: "strong" }, v));

async function editDevice(d) {
  const name = h("input", { value: d.name, maxlength: 63 }), site = h("input", { value: d.site, maxlength: 80 });
  const kind = select(KINDS, d.kind), crit = select(CRIT, d.criticality);
  const saved = await dialog((close) => [h("h2", {}, `Modifier ${d.name}`),
    h("p", { class: "muted small" }, "L'adresse, le profil d'accès et l'empreinte ne se modifient pas : retirez puis ajoutez à nouveau."),
    h("div", { class: "form" }, field("Nom", name), field("Site", site), h("div", { class: "form-row" }, field("Type", kind), field("Criticité", crit))),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try { await busy(e.currentTarget, patch(`/reseau/devices/${d.id}`, { name: name.value.trim(), site: site.value.trim(), kind: kind.value, criticality: crit.value })); close(true); }
        catch (err) { toast(err.message, "bad"); }
      } }, "Enregistrer"))]);
  if (saved) { toast("Équipement modifié.", "ok"); location.reload(); }
}

async function removeDevice(d) {
  if (!(await confirmDialog(`Retirer ${d.name} ?`, "Il ne sera plus supervisé ni sauvegardé. Ses versions de configuration seront supprimées. Code + visage demandés.", { ok: "Retirer", danger: true }))) return;
  try { await del(`/reseau/devices/${d.id}`, { stepup: d.id, why: `retirer ${d.name}` }); toast(`${d.name} retiré.`, "ok"); location.hash = "#/reseau/equipements"; }
  catch (e) { toast(e.message, "bad"); }
}

async function confirmFp(d) {
  const profiles = await get("/reseau/profiles");
  await testAndConfirm({ ip: d.ip, profile_id: d.profile_id, title: `Confirmer l'empreinte de ${d.name}`, profiles,
    onConfirm: (fp) => post(`/reseau/devices/${d.id}/fingerprint`, { fingerprint: fp }, { stepup: `fingerprint:${d.id}` }) });
  location.reload();
}

// Test de connexion + empreinte affichée en clair + confirmation humaine (premier contact).
async function testAndConfirm({ ip, profile_id, title, onConfirm, extra = null }) {
  return dialog((close) => {
    const out = h("div", { class: "stack" }, h("div", { class: "row muted" }, h("span", { class: "spin" }), `Test de ${ip} en cours…`));
    post("/reseau/devices/test", { ip, profile_id }).then((t) => {
      const line = (ok, label, detail) => h("li", {}, icon(ok ? "check" : "x", 16), h("span", { class: ok ? "ok" : "bad" }, label), h("span", { class: "muted" }, detail || ""));
      clear(out, h("ul", { class: "timeline" },
        line(t.ping.ok, "Ping", t.ping.ok ? `${fmt.num(t.ping.latency_ms, 1)} ms` : "pas de réponse"),
        line(t.snmp.ok, "SNMPv3 chiffré", t.snmp.ok ? `${t.snmp.sys_name} · ${t.snmp.sys_descr}` : t.snmp.error),
        line(t.ssh.ok, "SSH par clé", t.ssh.ok ? "connexion acceptée" : t.ssh.error)),
        t.snmp.suspicious ? note("Le nom ou la description de l'équipement contient du code : affiché comme texte, à vérifier.", "warn") : null);
      if (!t.ok || !t.fingerprint) { out.append(note("Test en échec : rien ne sera enregistré.", "bad")); return; }
      const chk = h("input", { type: "checkbox", id: "fpok" });
      const go = h("button", { class: "btn primary", disabled: true, onclick: async (e) => {
        try { await busy(e.currentTarget, onConfirm(t.fingerprint, t)); toast("Enregistré.", "ok"); close(true); }
        catch (err) { toast(err.message, "bad"); }
      } }, icon("face", 18), "Confirmer (code + visage)");
      chk.addEventListener("change", () => { go.disabled = !chk.checked; });
      out.append(h("div", { class: "note" }, icon("shield", 18), h("div", {},
          h("div", { class: "strong" }, "Empreinte SSH de l'équipement (premier contact)"),
          h("div", { class: "mono" }, t.fingerprint),
          h("div", { class: "small muted" }, "Comparez-la avec celle affichée sur l'équipement (show ip ssh / show crypto key). Ensuite, toute autre clé sera refusée."))),
        h("label", { class: "check" }, chk, "J'ai vérifié : c'est la bonne empreinte."), extra || "", h("div", { class: "dlg-actions" }, go));
    }).catch((e) => clear(out, note(e.message, "bad")));
    return [h("h2", {}, title), out, h("div", { class: "dlg-actions" }, h("button", { class: "btn ghost", onclick: () => close() }, "Fermer"))];
  }, { wide: true });
}

// ---------------------------------------------------------------- inventaire
export async function netInventory(main) {
  const [devices, profiles] = await Promise.all([get("/reseau/devices"), session.can("net:config") ? get("/reseau/profiles") : []]);
  const q = h("input", { type: "search", placeholder: "Filtrer (nom, adresse, site)…", "aria-label": "Filtrer" });
  const list = h("div");
  const draw = () => {
    const f = q.value.toLowerCase();
    list.replaceChildren(table([
      { label: "Nom", cell: (d) => h("span", { class: "strong" }, d.name) },
      { label: "Adresse", cell: (d) => h("span", { class: "mono" }, d.ip) },
      { label: "Type", cell: (d) => KINDS.find((k) => k[0] === d.kind)?.[1] || d.kind, cls: "hide-m" },
      { label: "Site", cell: (d) => d.site || "—", cls: "hide-m" },
      { label: "Criticité", cell: (d) => (d.criticality === "critique" ? tag("Critique", "warn") : d.criticality), cls: "hide-m" },
      { label: "État", cell: (d) => stateTag(d.state) },
      { label: "Empreinte", cell: (d) => (d.ssh_fingerprint ? tag("Confirmée", "ok") : tag("À confirmer", "warn")), cls: "hide-m" },
    ], devices.filter((d) => `${d.name} ${d.ip} ${d.site}`.toLowerCase().includes(f)),
    { onRow: (d) => (location.hash = `#/reseau/equipement/${d.id}`), empty: "Aucun équipement." }));
  };
  q.addEventListener("input", draw); draw();
  main.append(head("Équipements", `${devices.length} équipement(s) dans l'inventaire.`,
      session.can("net:config") ? h("a", { class: "btn", href: "#/reseau/import" }, icon("new", 16), "Importer, balayer") : null,
      session.can("net:config") ? h("button", { class: "btn primary", onclick: () => addDevice(profiles) }, icon("plug", 16), "Ajouter un équipement") : null),
    card(null, h("div", { class: "stack" }, q, list)));
}

async function addDevice(profiles) {
  if (!profiles.length) { toast("Créez d'abord un profil d'accès (Réseau › Réglages).", "bad"); return; }
  const name = h("input", { maxlength: 63, required: true, placeholder: "sw-etage-4" });
  const ip = h("input", { required: true, placeholder: "10.99.0.20", inputmode: "decimal" });
  const kind = select(KINDS, "switch"), crit = select(CRIT, "normale"), site = h("input", { maxlength: 80 });
  const prof = select(profiles.map((p) => [p.id, p.name]), profiles[0].id);
  const ok = await dialog((close) => [h("h2", {}, "Ajouter un équipement"),
    h("p", { class: "muted" }, "Vigil teste d'abord la connexion (ping, SNMPv3, SSH), vous montre l'empreinte de l'équipement, puis l'enregistre après votre confirmation."),
    h("div", { class: "form" }, h("div", { class: "form-row" }, field("Nom", name), field("Adresse IP de gestion", ip)),
      h("div", { class: "form-row" }, field("Type", kind), field("Criticité", crit)), field("Site", site),
      field("Profil d'accès (identifiants du coffre)", prof, "Aucun mot de passe ne se tape ici : les identifiants sont dans le coffre.")),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: () => {
        if (!name.value.trim() || !ip.value.trim()) { toast("Nom et adresse obligatoires.", "bad"); return; }
        close(true);
      } }, "Tester la connexion"))]);
  if (!ok) return;
  const done = await testAndConfirm({ ip: ip.value.trim(), profile_id: prof.value, title: `Ajouter ${name.value.trim()}`,
    onConfirm: (fp) => post("/reseau/devices", { name: name.value.trim(), ip: ip.value.trim(), kind: kind.value, site: site.value.trim(),
      criticality: crit.value, profile_id: prof.value, confirmed_fingerprint: fp }, { stepup: ip.value.trim(), why: `ajouter ${name.value.trim()}` }) });
  if (done) location.reload();
}

// ---------------------------------------------------------------- réglages (profils, plages, DHCP)
export async function netSettings(main) {
  const [profiles, ranges, dhcp] = await Promise.all([get("/reseau/profiles"), get("/reseau/settings/ranges"), get("/reseau/settings/dhcp")]);
  const rangesIn = h("textarea", { rows: 4 }, ranges.ranges.join("\n"));
  const dhcpIn = h("textarea", { rows: 3 }, dhcp.servers.join("\n"));
  main.append(head("Réglages du réseau", "Ce que Vigil a le droit de joindre, et avec quels identifiants."),
    h("div", { class: "grid g2" },
      card("Plages autorisées", h("div", { class: "form" },
        h("p", { class: "muted small" }, "Vigil ne contacte que ces plages. Toujours refusés : boucle locale, 169.254.0.0/16 (métadonnées cloud), multicast, adresses de Vigil. Une plage plus large qu'un /16 est refusée."),
        field("Une plage par ligne", rangesIn),
        h("button", { class: "btn primary", onclick: async (e) => {
          try { await busy(e.currentTarget, put("/reseau/settings/ranges", { ranges: rangesIn.value.split(/\s+/).filter(Boolean) }, { stepup: "ranges" })); toast("Plages enregistrées.", "ok"); }
          catch (err) { toast(err.message, "bad"); }
        } }, icon("face", 16), "Enregistrer (code + visage)"))),
      card("Serveurs DHCP légitimes", h("div", { class: "form" },
        h("p", { class: "muted small" }, "La sonde signale tout autre serveur DHCP comme pirate."),
        field("Une adresse par ligne", dhcpIn),
        h("button", { class: "btn primary", onclick: async (e) => {
          try { await busy(e.currentTarget, put("/reseau/settings/dhcp", { servers: dhcpIn.value.split(/\s+/).filter(Boolean) }, { stepup: "dhcp" })); toast("Serveurs DHCP enregistrés.", "ok"); }
          catch (err) { toast(err.message, "bad"); }
        } }, icon("face", 16), "Enregistrer (code + visage)")))),
    card("Profils d'accès", h("div", { class: "stack" },
      h("p", { class: "muted small" }, "Identifiants SNMPv3 et clés SSH, chiffrés dans le coffre pour le seul collecteur. Ils ne sont jamais réaffichés. Deux comptes par profil : lecture (supervision, sauvegarde) et modification (restauration, déploiement)."),
      table([
        { label: "Nom", cell: (p) => h("span", { class: "strong" }, p.name) },
        { label: "Utilisateur SNMPv3", cell: (p) => h("span", { class: "mono" }, `${p.snmp_user} · ${p.snmp}`), cls: "hide-m" },
        { label: "Clé de lecture", cell: (p) => keyCell(p.ssh_user, p.ssh_public_key) },
        { label: "Clé de modification", cell: (p) => (p.ssh_write_public_key ? keyCell(p.ssh_write_user, p.ssh_write_public_key) :
            h("button", { class: "btn small", onclick: () => writeKey(p) }, "Créer la clé")) },
      ], profiles, { empty: "Aucun profil." }),
      h("div", {}, h("button", { class: "btn primary", onclick: newProfile }, icon("new", 16), "Nouveau profil")))));
}

const keyCell = (user, pub) => h("div", { class: "row" }, h("span", { class: "mono small" }, user),
  h("button", { class: "btn small", onclick: () => navigator.clipboard.writeText(pub).then(() => toast("Clé publique copiée : à installer sur les équipements.", "ok")) }, "Copier la clé publique"));

async function writeKey(p) {
  try {
    const r = await post(`/reseau/profiles/${p.id}/write-key`, {}, { stepup: `profile-write:${p.id}`, why: "créer la clé du compte de modification" });
    await dialog((close) => [h("h2", {}, "Clé du compte de modification"),
      h("p", { class: "muted" }, `À installer sur les équipements pour l'utilisateur ${r.ssh_write_user} (droits de configuration). La clé privée reste dans le coffre.`),
      h("pre", { class: "code" }, r.ssh_write_public_key), h("div", { class: "dlg-actions" }, h("button", { class: "btn primary", onclick: () => close() }, "Fermer"))]);
    location.reload();
  } catch (e) { toast(e.message, "bad"); }
}

async function newProfile() {
  const name = h("input", { maxlength: 80 }), user = h("input", { maxlength: 64, value: "vigil-mon" });
  const auth = h("input", { type: "password", autocomplete: "off", minlength: 12 }), priv = h("input", { type: "password", autocomplete: "off", minlength: 12 });
  const done = await dialog((close) => [h("h2", {}, "Nouveau profil d'accès"),
    note("Seule fois où un identifiant d'équipement se saisit : il est chiffré dès réception, pour le collecteur seul, et ne sera plus jamais affiché.", "", "shield"),
    h("div", { class: "form" }, field("Nom du profil", name), field("Utilisateur SNMPv3 (authPriv, SHA-256 + AES-128)", user),
      h("div", { class: "form-row" }, field("Phrase d'authentification", auth, "12 caractères au moins"), field("Phrase de chiffrement", priv, "12 caractères au moins"))),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try {
          const r = await busy(e.currentTarget, post("/reseau/profiles", { name: name.value.trim(), snmp_user: user.value.trim(), snmp_auth: auth.value, snmp_priv: priv.value },
            { stepup: `profile:${name.value.trim()}` }));
          auth.value = priv.value = "";
          close(r);
        } catch (err) { toast(err.message, "bad"); }
      } }, icon("face", 16), "Créer (code + visage)"))]);
  if (done) { toast("Profil créé ; une clé SSH de lecture a été générée.", "ok"); location.reload(); }
}
