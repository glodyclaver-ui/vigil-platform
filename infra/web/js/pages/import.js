// Import CSV et balayage d'une plage : chaque équipement est testé, puis importé après confirmation des empreintes.
import { get, post } from "../api.js";
import { busy, card, clear, field, h, icon, note, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const ST = { ok: ["Prêt", "ok"], known: ["Déjà inscrit", "info"], refused: ["Refusé", "bad"], failed: ["Échec du test", "bad"],
             no_snmp: ["Sans SNMP", "warn"], pending: ["En test", ""], imported: ["Importé", "ok"] };

export async function netImport(main) {
  const profiles = await get("/reseau/profiles");
  const opt = () => h("select", {}, profiles.map((p) => h("option", { value: p.id }, p.name)));
  const result = h("div");
  const csv = h("textarea", { rows: 8, placeholder: "nom;ip;type;site;criticite\nsw-etage-4;10.99.0.20;switch;Siège;normale" });
  const file = h("input", { type: "file", accept: ".csv,text/csv" });
  file.addEventListener("change", async () => { const f = file.files[0]; if (f && f.size < 65536) csv.value = await f.text(); else if (f) toast("Fichier trop gros (64 Ko au plus).", "bad"); });
  const p1 = opt(), p2 = opt();
  const cidr = h("input", { placeholder: "10.99.0.0/24" });
  main.append(head("Import et balayage", "Ajouter beaucoup d'équipements d'un coup, toujours avec test et confirmation."),
    h("div", { class: "grid g2" },
      card("Importer un fichier CSV", h("div", { class: "form" },
        note("Colonnes : nom, ip, type, site, criticite. Aucune colonne de mot de passe : un tel fichier est refusé (les identifiants passent par le coffre).", "", "shield"),
        field("Fichier", file), field("…ou contenu collé", csv), field("Profil d'accès", p1),
        h("button", { class: "btn primary", onclick: async (e) => {
          try { const b = await busy(e.currentTarget, post("/reseau/imports/csv", { csv: csv.value, profile_id: p1.value })); watch(result, b.id); }
          catch (err) { toast(err.message, "bad"); }
        } }, icon("new", 16), "Analyser et tester"))),
      card("Balayer une plage", h("div", { class: "form" },
        h("p", { class: "muted small" }, "Ping de chaque adresse puis identification SNMPv3 des répondants. /22 au plus, dans une plage autorisée. Session ouverte avec le visage requise."),
        field("Plage", cidr), field("Profil d'accès", p2),
        h("button", { class: "btn primary", onclick: async (e) => {
          try { const b = await busy(e.currentTarget, post("/reseau/sweeps", { cidr: cidr.value.trim(), profile_id: p2.value })); watch(result, b.id); }
          catch (err) { toast(err.message, "bad"); }
        } }, icon("radar", 16), "Balayer")))),
    result);
}

async function watch(box, id) {
  let b;
  for (;;) {
    b = await get(`/reseau/batches/${id}`);
    if (b.status !== "testing") break;
    const p = b.progress || {};
    clear(box, card(null, h("div", { class: "row muted" }, h("span", { class: "spin" }),
      p.total ? `Balayage : ${p.scanned} / ${p.total} adresses…` : "Test des équipements en cours…")));
    await new Promise((r) => setTimeout(r, 1500));
  }
  const checks = new Map();
  const site = h("input", { maxlength: 80, placeholder: "Site (facultatif)" });
  const agree = h("input", { type: "checkbox" });
  clear(box, card(`Résultat (${b.source === "csv" ? "import CSV" : `balayage ${b.params.cidr}`})`, h("div", { class: "stack" },
    table([
      { label: "", cell: (r) => { if (r.status !== "ok") return ""; const c = h("input", { type: "checkbox", checked: true, "aria-label": `Importer ${r.ip}` }); checks.set(r.ip, [c, r]); return c; } },
      { label: "Adresse", cell: (r) => h("span", { class: "mono" }, r.ip) },
      { label: "Nom", cell: (r) => h("span", {}, r.name || r.sys_name || "—", r.suspicious ? h("span", {}, " ", tag("Texte suspect", "bad")) : null) },
      { label: "Statut", cell: (r) => h("div", {}, tag(...(ST[r.status] || [r.status])), r.error ? h("div", { class: "muted small" }, r.error) : null) },
      { label: "Empreinte SSH", cell: (r) => (r.fingerprint ? h("span", { class: "mono small" }, r.fingerprint) : "—"), cls: "hide-m" },
    ], b.rows),
    b.status === "ready" && checks.size ? h("div", { class: "form" }, field("Site", site),
      h("label", { class: "check" }, agree, "J'ai vérifié les empreintes SSH des équipements cochés."),
      h("div", {}, h("button", { class: "btn primary", onclick: async (e) => {
        const items = [...checks.values()].filter(([c]) => c.checked).map(([, r]) => ({ ip: r.ip, name: r.name || null, fingerprint: r.fingerprint }));
        if (!items.length || !agree.checked) { toast("Cochez des équipements et confirmez les empreintes.", "bad"); return; }
        try { const r = await busy(e.currentTarget, post(`/reseau/batches/${id}/confirm`, { items, site: site.value.trim() }, { stepup: `batch:${id}`, why: `importer ${items.length} équipement(s)` }));
              toast(`${r.created.length} équipement(s) ajouté(s).`, "ok"); watch(box, id); }
        catch (err) { toast(err.message, "bad"); }
      } }, icon("face", 16), "Importer (code + visage)"))) : null)));
}
