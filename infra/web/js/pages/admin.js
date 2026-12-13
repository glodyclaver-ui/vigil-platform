// Administration (adresse dédiée, réseau interne seulement) : comptes, rôles, sessions, journaux d'audit.
import { del, get, post, put, session } from "../api.js";
import { busy, card, confirmDialog, dialog, fmt, h, icon, note, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const ROLES = [["lecteur", "Consultation"], ["technicien", "Technicien réseau"], ["admin", "Administrateur"], ["superadmin", "Super-administrateur"]];

export async function adminUsers(main) {
  const users = await get("/auth/admin/users");
  main.append(head("Utilisateurs et rôles", "Changer un rôle ou supprimer un compte demande votre code et votre visage."),
    note("Chaque droit est revérifié par le serveur à chaque requête : retirer un rôle prend effet immédiatement.", "", "face"),
    card(null, table([
      { label: "Compte", cell: (u) => h("span", { class: "strong" }, u.email) },
      { label: "Rôles", cell: (u) => h("div", { class: "row" }, u.roles.map((r) => tag(ROLES.find((x) => x[0] === r)?.[1] || r, r.includes("admin") ? "warn" : ""))) },
      { label: "Visage", cell: (u) => u.passkeys ? tag(`${u.passkeys} appareil(s)`, "ok") : tag("Aucun", "bad") },
      { label: "", cell: (u) => u.id === session.me.id ? h("span", { class: "faint small" }, "vous") : h("div", { class: "row" },
          session.can("roles:write") ? h("button", { class: "btn small", onclick: () => editRoles(u) }, "Rôles") : null,
          session.can("sessions:revoke") ? h("button", { class: "btn small", onclick: async () => { const r = await post(`/auth/admin/users/${u.id}/sessions/revoke`); toast(`${r.revoked} session(s) fermée(s).`, "ok"); } }, "Fermer ses sessions") : null,
          session.can("users:delete") ? h("button", { class: "btn small danger", onclick: async () => {
            if (!(await confirmDialog(`Supprimer ${u.email} ?`, "Le compte et toutes ses sessions sont supprimés. Code + visage demandés.", { ok: "Supprimer", danger: true }))) return;
            try { await del(`/auth/admin/users/${u.id}`, { stepup: u.id, why: `supprimer ${u.email}` }); location.reload(); } catch (e) { toast(e.message, "bad"); }
          } }, "Supprimer") : null) },
    ], users), null, "flush"));
}

async function editRoles(u) {
  const boxes = ROLES.map(([r, l]) => [h("input", { type: "checkbox", value: r, checked: u.roles.includes(r) }), l]);
  const ok = await dialog((close) => [h("h2", {}, `Rôles de ${u.email}`),
    h("div", { class: "stack" }, boxes.map(([c, l]) => h("label", { class: "check" }, c, l))),
    note("Administrateur et super-administrateur : connexion avec le visage obligatoire.", "", "face"),
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try { await busy(e.currentTarget, put(`/auth/admin/users/${u.id}/roles`, { roles: boxes.filter(([c]) => c.checked).map(([c]) => c.value) }, { stepup: u.id, why: `changer les rôles de ${u.email}` })); close(true); }
        catch (err) { toast(err.message, "bad"); }
      } }, icon("face", 16), "Enregistrer (code + visage)"))]);
  if (ok) location.reload();
}

export async function adminAudit(main) {
  const canNet = session.can("audit:read");
  const [a, n, va, vn] = await Promise.all([get("/auth/admin/audit?limit=200"), canNet ? get("/reseau/audit?limit=200").catch(() => []) : [],
    get("/auth/admin/audit/verify"), canNet ? get("/reseau/audit/verify").catch(() => null) : null]);
  const rows = [...a.map((x) => ({ ...x, module: "sécurité" })), ...n].sort((x, y) => (x.ts < y.ts ? 1 : -1));
  const chain = (v, label) => v ? (v.intact ? note(`Journal ${label} intact : ${v.checked} entrées vérifiées (chaîne HMAC).`, "ok", "check")
    : note(`Journal ${label} ALTÉRÉ à l'entrée ${v.broken_at} : ${v.reason}`, "bad")) : null;
  main.append(head("Journal d'audit", "Chaque connexion, validation et modification, avec l'adresse IP et l'appareil. En ajout seul : personne ne peut le modifier."),
    h("div", { class: "grid g2" }, chain(va, "Sécurité"), chain(vn, "Réseau et Sauvegardes")),
    card(null, table([
      { label: "Quand", cell: (e) => h("span", { class: "nowrap" }, fmt.date(e.ts)) },
      { label: "Module", cell: (e) => tag(e.module), cls: "hide-m" },
      { label: "Action", cell: (e) => h("span", { class: "mono small" }, e.action) },
      { label: "Qui", cell: (e) => e.actor || "—" },
      { label: "Résultat", cell: (e) => e.outcome === "success" ? tag("OK", "ok") : tag(e.outcome, e.outcome === "refused" ? "warn" : "bad") },
      { label: "IP · appareil", cell: (e) => h("div", {}, h("div", { class: "mono small" }, e.ip), h("div", { class: "faint small" }, (e.user_agent || "").slice(0, 48))), cls: "hide-m" },
    ], rows.slice(0, 300)), null, "flush"));
}
