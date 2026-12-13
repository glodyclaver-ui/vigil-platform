// Vigil Sauvegardes : versions (masquées), comparaison, restauration, conformité, déploiements à quatre yeux.
import { del, download, get, patch, post, put, session } from "../api.js";
import { onLive } from "../app.js";
import { busy, card, clear, dialog, field, fmt, h, icon, note, sevTag, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const TRIG = { "planifiée": "Planifiée", "manuelle": "Manuelle", "restauration": "Restauration", "déploiement": "Déploiement" };
const compTag = (c) => !c || c.total === undefined ? tag("—") : c.failed.length ? tag(`${c.failed.length} écart(s)`, "warn") : tag("Conforme", "ok");

function diffView(unified) {
  return h("pre", { class: "code", "aria-label": "Différences" }, unified.split("\n").map((l) =>
    h("span", { class: l.startsWith("@@") ? "hunk" : l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : "" }, l + "\n")));
}

// ---------------------------------------------------------------- liste des équipements
export async function bakDevices(main) {
  const [ov, devs] = await Promise.all([get("/sauvegardes/overview"), get("/sauvegardes/devices")]);
  const run = session.can("bak:run");
  main.append(head("Sauvegardes", `Sauvegarde automatique toutes les ${ov.settings.interval_minutes} min · secrets toujours masqués.`,
      run ? h("button", { class: "btn primary", onclick: async (e) => { await busy(e.currentTarget, post("/sauvegardes/run", { device_ids: [] })); toast("Sauvegarde de tous les équipements lancée.", "ok"); } }, icon("save", 16), "Tout sauvegarder maintenant") : null),
    ov.changed_outside_vigil ? note(`${ov.changed_outside_vigil} modification(s) faite(s) en dehors de Vigil ont été détectées : comparez les versions.`, "warn") : null,
    card(null, table([
      { label: "Équipement", cell: (d) => h("span", { class: "strong" }, d.name) },
      { label: "Dernière version", cell: (d) => d.last ? h("span", { title: fmt.date(d.last.taken_at) }, fmt.ago(d.last.taken_at)) : h("span", { class: "faint" }, "jamais") },
      { label: "Versions", cell: (d) => String(d.versions), cls: "num hide-m" },
      { label: "Conformité", cell: (d) => compTag(d.last?.compliance) },
      { label: "État", cell: (d) => d.error ? h("span", { class: "warn small" }, d.error) : d.last?.outside_vigil ? tag("Modifiée hors Vigil", "warn") : tag("OK", "ok"), cls: "hide-m" },
    ], devs, { onRow: (d) => (location.hash = `#/sauvegardes/equipement/${d.id}`) }), null, "flush"));
}

// ---------------------------------------------------------------- un équipement : versions, comparer, restaurer
export async function bakDevice(main, id) {
  const [dev, versions] = await Promise.all([get(`/reseau/devices/${id}`), get(`/sauvegardes/devices/${id}/versions`)]);
  const view = h("div");
  let a = versions[1]?.id, b = versions[0]?.id;
  async function show() {
    if (!versions.length) { view.replaceChildren(h("div", { class: "empty" }, "Aucune version pour l'instant.")); return; }
    if (a && b && a !== b) {
      const d = await get(`/sauvegardes/diff?a=${a}&b=${b}`);
      view.replaceChildren(card(`Différences : ${d.added} ajout(s), ${d.removed} suppression(s)`, d.unified ? diffView(d.unified) : h("div", { class: "empty" }, "Identiques.")));
    } else {
      const v = await get(`/sauvegardes/versions/${b}`);
      view.replaceChildren(card(`Version du ${fmt.date(v.taken_at)}`, h("pre", { class: "code" }, v.config)));
    }
  }
  const pickA = h("select", { "aria-label": "Version de référence" }), pickB = h("select", { "aria-label": "Version comparée" });
  const opts = (sel, cur) => { sel.replaceChildren(h("option", { value: "" }, "— aucune —"),
    versions.map((v) => h("option", { value: v.id, selected: v.id === cur }, `${fmt.date(v.taken_at)} · ${TRIG[v.trigger] || v.trigger}`))); };
  opts(pickA, a); opts(pickB, b);
  pickA.addEventListener("change", () => { a = pickA.value; show(); });
  pickB.addEventListener("change", () => { b = pickB.value; show(); });
  const last = versions[0];
  main.append(h("div", { class: "crumbs" }, h("a", { href: "#/sauvegardes" }, "Sauvegardes"), " / ", dev.name),
    head(dev.name, `${versions.length} version(s) · ${dev.ip}`,
      session.can("bak:run") ? h("button", { class: "btn", onclick: async (e) => {
        const r = await busy(e.currentTarget, post("/sauvegardes/run", { device_ids: [id] }));
        for (let i = 0; i < 30; i++) { const j = await get(`/sauvegardes/jobs/${r.job}`); if (j.done) break; await new Promise((x) => setTimeout(x, 1000)); }
        location.reload();
      } }, icon("save", 16), "Sauvegarder maintenant") : null),
    last?.compliance?.failed?.length ? card("Écarts aux règles (dernière version)", h("ul", { class: "timeline" }, last.compliance.failed.map((f) =>
      h("li", {}, sevTag(f.severity), h("div", {}, h("div", { class: "strong" }, f.name), h("div", { class: "muted small" }, f.advice)))))) : null,
    h("div", { class: "grid g21" },
      h("div", { class: "stack" }, card("Comparer", h("div", { class: "form-row" }, field("Avant", pickA), field("Après", pickB))), view),
      card("Historique", table([
        { label: "Date", cell: (v) => h("div", {}, h("div", { class: "strong" }, fmt.date(v.taken_at)), h("div", { class: "muted small" }, TRIG[v.trigger] || v.trigger, v.taken_by ? ` · ${v.taken_by}` : "")) },
        { label: "", cell: (v) => h("div", {}, v.outside_vigil ? tag("Hors Vigil", "warn") : null, " ", compTag(v.compliance)) },
        { label: "", cell: (v) => h("div", { class: "row" },
            session.can("bak:download") ? h("button", { class: "btn small", title: "Télécharger (masqué)", onclick: () => download(`/sauvegardes/versions/${v.id}/download`, `${dev.name}-${v.taken_at.slice(0, 16).replace(/[:T]/g, "-")}.txt`, { stepup: `version:${v.id}`, why: "télécharger la configuration (secrets masqués)" }).catch((e) => toast(e.message, "bad")) }, icon("down", 14)) : null,
            session.can("bak:restore") && v.id !== versions[0].id ? h("button", { class: "btn small", onclick: () => restore(dev, v) }, icon("restore", 14), "Restaurer") : null) },
      ], versions), null, "flush")));
  await show();
}

async function restore(dev, v) {
  await dialog((close) => {
    const box = h("div", { class: "stack" },
      h("p", {}, `Remettre sur ${dev.name} la configuration du ${fmt.date(v.taken_at)}.`),
      note("Sécurité : la modification part avec un minuteur sur l'équipement. Vigil vérifie ensuite qu'il répond (ping, SSH, SNMP) et ne confirme qu'après. Sinon, l'équipement revient seul à sa configuration actuelle.", "", "shield"),
      h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
        h("button", { class: "btn primary", onclick: async (e) => {
          try {
            const r = await busy(e.currentTarget, post("/sauvegardes/restores", { device_id: dev.id, version_id: v.id }, { stepup: `restore:${dev.id}:${v.id}`, why: `restaurer ${dev.name}` }));
            track(box, r.id);
          } catch (err) { toast(err.message, "bad"); }
        } }, icon("face", 16), "Restaurer (code + visage)")));
    return [h("h2", {}, "Restaurer une version"), box];
  });
  location.reload();
}

async function track(box, id) {
  const LABEL = { queued: "En attente", applying: "Application…", verifying: "Vérification…", confirmed: "Confirmée", reverted: "Non confirmée : retour automatique", failed: "Échec" };
  for (;;) {
    const r = await get(`/sauvegardes/restores/${id}`);
    clear(box, h("div", { class: "row" }, ["confirmed"].includes(r.status) ? icon("check", 18) : ["reverted", "failed"].includes(r.status) ? icon("bang", 18) : h("span", { class: "spin" }),
        h("strong", {}, LABEL[r.status] || r.status)),
      h("ul", { class: "timeline" }, r.log.map((x) => h("li", {}, h("span", { class: "muted small nowrap" }, fmt.date(x.at)), h("span", { class: "strong" }, x.step), h("span", { class: "muted" }, x.detail)))));
    if (["confirmed", "reverted", "failed"].includes(r.status)) return;
    await new Promise((x) => setTimeout(x, 1500));
  }
}

// ---------------------------------------------------------------- conformité
export async function bakCompliance(main) {
  const c = await get("/sauvegardes/compliance");
  const can = session.can("bak:approve");
  main.append(head("Conformité", "Chaque nouvelle version est vérifiée contre ces règles ; une règle cassée déclenche un e-mail.",
      can ? h("button", { class: "btn primary", onclick: addRule }, icon("new", 16), "Nouvelle règle") : null),
    h("div", { class: "grid g2" },
      card("Par équipement", table([
        { label: "Équipement", cell: (d) => h("a", { href: `#/sauvegardes/equipement/${d.device_id}`, class: "strong" }, d.name) },
        { label: "Score", cell: (d) => h("div", { class: "stack" }, h("span", {}, `${d.passed} / ${d.total}`), h("div", { class: "bar" }, barFill(d.passed / (d.total || 1)))) },
        { label: "Écarts", cell: (d) => d.failed.length ? h("div", {}, d.failed.map((f) => h("div", { class: "small" }, sevTag(f.severity), " ", f.name))) : tag("Conforme", "ok") },
      ], c.devices), null, "flush"),
      card("Règles", table([
        { label: "Règle", cell: (r) => h("div", {}, h("div", { class: "strong" }, r.name), h("div", { class: "mono small muted" }, `${r.kind === "required" ? "doit contenir" : "ne doit pas contenir"} ${r.pattern}`)) },
        { label: "Gravité", cell: (r) => sevTag(r.severity) },
        { label: "En écart", cell: (r) => r.failing.length ? h("span", { class: "warn small" }, r.failing.join(", ")) : h("span", { class: "faint" }, "—"), cls: "hide-m" },
        { label: "", cell: (r) => can ? h("div", { class: "row" },
            h("label", { class: "check small" }, h("input", { type: "checkbox", checked: r.enabled, onchange: async (e) => { await patch(`/sauvegardes/rules/${r.id}`, { enabled: e.currentTarget.checked }); toast("Règle mise à jour.", "ok"); } }), "Active"),
            r.builtin ? null : h("button", { class: "btn small danger", onclick: async () => { await del(`/sauvegardes/rules/${r.id}`); location.reload(); } }, "Supprimer")) : (r.enabled ? tag("Active", "ok") : tag("Inactive")) },
      ], c.rules), null, "flush")));
}
const barFill = (ratio) => { const i = h("i"); i.style.width = `${Math.round(ratio * 100)}%`; return i; };

async function addRule() {
  const name = h("input", { maxlength: 120 }), kind = h("select", {}, h("option", { value: "required" }, "La configuration doit contenir"), h("option", { value: "forbidden" }, "La configuration ne doit pas contenir"));
  const pattern = h("input", { maxlength: 200, class: "mono", placeholder: "^banner motd" }), sev = h("select", {}, h("option", { value: "maj" }, "Majeure"), h("option", { value: "crit" }, "Critique"), h("option", { value: "min" }, "Mineure"));
  const advice = h("input", { maxlength: 255 });
  const ok = await dialog((close) => [h("h2", {}, "Nouvelle règle de conformité"),
    h("div", { class: "form" }, field("Nom", name), field("Type", kind), field("Motif (expression régulière, ligne par ligne)", pattern, "200 caractères au plus ; les motifs à risque d'emballement (ex. (a+)+) sont refusés."),
      field("Gravité", sev), field("Conseil affiché", advice)),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try { await busy(e.currentTarget, post("/sauvegardes/rules", { name: name.value.trim(), kind: kind.value, pattern: pattern.value, severity: sev.value, advice: advice.value.trim() })); close(true); }
        catch (err) { toast(err.message, "bad"); }
      } }, "Ajouter"))]);
  if (ok) location.reload();
}

// ---------------------------------------------------------------- déploiements
export async function bakDeployments(main) {
  const [list, settings] = await Promise.all([get("/sauvegardes/deployments"), get("/sauvegardes/settings")]);
  const ST = { pending: ["En attente d'approbation", "warn"], running: ["En cours", "info"], done: ["Terminé", "ok"], stopped: ["Arrêté (erreur)", "bad"],
               rejected: ["Refusé", "bad"], cancelled: ["Annulé", ""] };
  const detail = h("div");
  main.append(head("Déploiements", `Équipement test, puis lots de 5, arrêt à la première erreur · retour automatique au bout de ${settings.revert_timer_s} s si l'équipement ne répond plus.`,
      session.can("bak:run") ? h("button", { class: "btn primary", onclick: newDeployment }, icon("layers", 16), "Nouveau déploiement") : null),
    h("div", { class: "grid g21" },
      card(null, table([
        { label: "Nom", cell: (d) => h("span", { class: "strong" }, d.name) },
        { label: "Équipements", cell: (d) => String(d.device_ids.length), cls: "num" },
        { label: "Demandé par", cell: (d) => d.created_by, cls: "hide-m" },
        { label: "État", cell: (d) => tag(...(ST[d.status] || [d.status])) },
      ], list, { onRow: (d) => open(d.id), empty: "Aucun déploiement." }), null, "flush"), detail));

  async function open(id) {
    const d = await get(`/sauvegardes/deployments/${id}`);
    const mine = d.created_by === session.me.email;
    const res = d.results?.devices || {};
    clear(detail, card(d.name, h("div", { class: "stack" },
      h("div", { class: "row" }, tag(...(ST[d.status] || [d.status])), h("span", { class: "muted small" }, `par ${d.created_by}`, d.approved_by ? ` · décidé par ${d.approved_by}` : "")),
      h("pre", { class: "code" }, d.lines.join("\n")),
      Object.keys(res).length ? table([{ label: "Équipement", cell: (r) => r.name }, { label: "Résultat", cell: (r) => r.status }], (d.results.order || []).map((i) => res[i])) :
        h("div", { class: "stack" }, h("h3", {}, "Aperçu (prévision)"), Object.values(d.preview).map((p) => h("div", { class: "stack" },
          h("div", { class: "row" }, h("strong", {}, p.name), p.fixes.length ? tag(`corrige : ${p.fixes.join(", ")}`, "ok") : null, p.breaks.length ? tag(`casse : ${p.breaks.join(", ")}`, "bad") : null,
            !p.added && !p.removed ? tag("déjà en place") : null),
          p.unified ? diffView(p.unified) : null))),
      d.status === "pending" && session.can("bak:approve") ? (mine ? note("Quatre yeux : un autre administrateur doit approuver ce déploiement.", "", "face") :
        h("div", { class: "row" },
          h("button", { class: "btn primary", onclick: async (e) => { try { await busy(e.currentTarget, post(`/sauvegardes/deployments/${id}/approve`, {}, { stepup: `deploy:${id}`, why: `approuver « ${d.name} »` })); toast("Approuvé : déploiement lancé.", "ok"); open(id); } catch (err) { toast(err.message, "bad"); } } }, icon("face", 16), "Approuver et lancer (code + visage)"),
          h("button", { class: "btn danger", onclick: async () => { await post(`/sauvegardes/deployments/${id}/reject`); open(id); } }, "Refuser"))) : null,
      ["pending", "running"].includes(d.status) && session.can("bak:run") ? h("button", { class: "btn", onclick: async () => { await post(`/sauvegardes/deployments/${id}/cancel`); open(id); } }, "Annuler") : null)));
    if (d.status === "running") setTimeout(() => open(id), 2000);
  }
  return onLive(() => {});
}

async function newDeployment() {
  const devs = await get("/sauvegardes/devices");
  const name = h("input", { maxlength: 120, placeholder: "Activer Dynamic ARP Inspection" });
  const lines = h("textarea", { rows: 6, placeholder: "ip arp inspection vlan 10,20" });
  const boxes = devs.filter((d) => d.fingerprint_confirmed && d.last).map((d) => [h("input", { type: "checkbox", value: d.id }), d]);
  const ok = await dialog((close) => [h("h2", {}, "Nouveau déploiement"),
    note("Interdit : effacement, redémarrage, comptes, AAA, Telnet, communauté SNMP, mot de passe en clair, secrets (passer par le coffre), commandes arbitraires.", "", "shield"),
    h("div", { class: "form" }, field("Nom", name), field("Lignes de configuration (une par ligne, « no … » pour retirer)", lines),
      h("fieldset", { class: "stack" }, h("legend", { class: "muted small" }, "Équipements (le premier coché sert d'équipement test)"),
        boxes.map(([c, d]) => h("label", { class: "check" }, c, d.name, h("span", { class: "muted small" }, ` · ${d.ip}`))))),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try {
          await busy(e.currentTarget, post("/sauvegardes/deployments", { name: name.value.trim(), lines: lines.value.split("\n"),
            device_ids: boxes.filter(([c]) => c.checked).map(([c]) => c.value) }));
          close(true);
        } catch (err) { toast(err.message, "bad"); }
      } }, "Préparer l'aperçu"))], { wide: true });
  if (ok) { toast("Déploiement préparé : un autre administrateur doit l'approuver.", "ok"); location.reload(); }
}
