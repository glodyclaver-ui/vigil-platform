// Vigil · application d'une seule page, routes dans l'ancre (#/…).
// L'espace d'administration n'apparaît que si la page est ouverte par son adresse dédiée (non publiée,
// filtrée par adresse IP par Caddy) ; le serveur revérifie de toute façon chaque droit.
import { get, loadMe, logout, refresh, session } from "./api.js";
import { clear, h, icon, toast } from "./dom.js";
import { authPage } from "./pages/auth.js";
import { homePage } from "./pages/home.js";
import { netOverview, netDevice, netInventory, netSettings } from "./pages/reseau.js";
import { netTopology } from "./pages/topologie.js";
import { netAlerts } from "./pages/alertes.js";
import { netImport } from "./pages/import.js";
import { bakDevices, bakDevice, bakCompliance, bakDeployments } from "./pages/sauvegardes.js";
import { accountPage } from "./pages/compte.js";
import { adminUsers, adminAudit } from "./pages/admin.js";
import { aboutPage } from "./pages/apropos.js";

export const ADMIN_MODE = location.pathname !== "/" && location.pathname !== "/index.html";

const ROUTES = [
  [/^\/$/, homePage, "accueil"],
  [/^\/reseau$/, netOverview, "reseau"],
  [/^\/reseau\/equipements$/, netInventory, "inventaire"],
  [/^\/reseau\/equipement\/([\w-]+)$/, netDevice, "inventaire"],
  [/^\/reseau\/topologie$/, netTopology, "topologie"],
  [/^\/reseau\/alertes$/, netAlerts, "alertes"],
  [/^\/reseau\/import$/, netImport, "import"],
  [/^\/reseau\/reglages$/, netSettings, "reglages"],
  [/^\/sauvegardes$/, bakDevices, "sauvegardes"],
  [/^\/sauvegardes\/equipement\/([\w-]+)$/, bakDevice, "sauvegardes"],
  [/^\/sauvegardes\/conformite$/, bakCompliance, "conformite"],
  [/^\/sauvegardes\/deploiements$/, bakDeployments, "deploiements"],
  [/^\/compte$/, accountPage, "compte"],
  [/^\/admin\/utilisateurs$/, adminUsers, "admin-users"],
  [/^\/admin\/journal$/, adminAudit, "admin-audit"],
  [/^\/a-propos$/, aboutPage, "apropos"],
];

const NAV = [
  [null, [["accueil", "#/", "grid", "Accueil"]]],
  ["Réseau", [["reseau", "#/reseau", "radar", "Vue d'ensemble", "net:read"], ["inventaire", "#/reseau/equipements", "server", "Équipements", "net:read"],
              ["topologie", "#/reseau/topologie", "topo", "Topologie", "net:read"], ["alertes", "#/reseau/alertes", "bell", "Alertes", "net:read"],
              ["import", "#/reseau/import", "new", "Import et balayage", "net:config"], ["reglages", "#/reseau/reglages", "sliders", "Réglages", "net:config"]]],
  ["Sauvegardes", [["sauvegardes", "#/sauvegardes", "save", "Versions", "bak:read"], ["conformite", "#/sauvegardes/conformite", "check", "Conformité", "bak:read"],
                   ["deploiements", "#/sauvegardes/deploiements", "layers", "Déploiements", "bak:read"]]],
  ["Sécurité", [["compte", "#/compte", "face", "Mon compte et mon visage"]]],
];
const ADMIN_NAV = ["Administration", [["admin-users", "#/admin/utilisateurs", "face", "Utilisateurs et rôles", "users:read"],
                                      ["admin-audit", "#/admin/journal", "list", "Journal d'audit", "audit:read"]]];
const TABS = [["accueil", "#/", "grid", "Accueil"], ["reseau", "#/reseau", "radar", "Réseau"], ["alertes", "#/reseau/alertes", "bell", "Alertes"],
              ["sauvegardes", "#/sauvegardes", "save", "Sauvegardes"], ["compte", "#/compte", "face", "Compte"]];

// ---------------------------------------------------------------- thème
const THEME_KEY = "vigil-theme";       // préférence d'affichage seulement (aucune donnée sensible)
function readTheme() { try { return localStorage.getItem(THEME_KEY); } catch { return null; } }
export function applyTheme(t) {
  document.documentElement.dataset.theme = t || (matchMedia("(prefers-color-scheme: light)").matches ? "clair" : "sombre");
}
function toggleTheme() {
  const next = document.documentElement.dataset.theme === "clair" ? "sombre" : "clair";
  try { localStorage.setItem(THEME_KEY, next); } catch { /* navigation privée */ }
  applyTheme(next);
}

// ---------------------------------------------------------------- flux en direct (un seul WebSocket)
const live = { ws: null, subs: new Set(), retry: 0 };
export function onLive(fn) { live.subs.add(fn); return () => live.subs.delete(fn); }
function connectLive() {
  if (live.ws || !session.can("net:read")) return;
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/reseau/live`);
  live.ws = ws;
  ws.onopen = () => ws.send(JSON.stringify({ token: session.token }));   // jeton dans le 1er message, jamais dans l'URL
  ws.onmessage = (m) => { let ev; try { ev = JSON.parse(m.data); } catch { return; }
    live.retry = 0;
    if (ev.type === "alert" && ev.severity === "crit") toast(ev.message, "bad");
    if (ev.type === "detection" && ev.severity === "crit") toast(`${ev.summary} · ${ev.where}`, "bad");
    for (const fn of live.subs) fn(ev); };
  ws.onclose = async () => { live.ws = null; if (!session.token) return;
    live.retry = Math.min(live.retry + 1, 6); await new Promise((r) => setTimeout(r, 1000 * 2 ** live.retry));
    if (live.retry > 2) await refresh();
    connectLive(); };
}

// ---------------------------------------------------------------- squelette
function shell(active) {
  const groups = [...NAV, ...(ADMIN_MODE ? [ADMIN_NAV] : [])];
  const me = session.me;
  const navEl = h("nav", { class: "side", "aria-label": "Menu principal" },
    h("a", { class: "brand", href: "#/" }, h("span", { class: "logo" }, icon("face", 22)), h("span", {}, "Vigil")),
    groups.map(([title, items]) => {
      const vis = items.filter((i) => !i[4] || session.can(i[4]));
      if (!vis.length) return null;
      return [title ? h("div", { class: "nav-group" }, title) : null,
        vis.map(([key, href, ic, label]) => h("a", { class: "nav", href, "aria-current": key === active ? "page" : null, title: label },
          icon(ic, 18), h("span", { class: "lbl" }, label), key === "alertes" ? h("span", { class: "count", id: "nav-alerts" }) : null))];
    }),
    h("div", { class: "side-foot" },
      h("a", { class: "nav", href: "#/a-propos", "aria-current": active === "apropos" ? "page" : null, title: "À propos" }, icon("chip", 18), h("span", { class: "lbl" }, "À propos")),
      h("button", { class: "nav btn ghost", type: "button", onclick: toggleTheme, title: "Thème clair ou sombre" }, icon("theme", 18), h("span", { class: "lbl" }, "Thème clair / sombre")),
      h("div", { class: "whoami" }, icon("face", 18), h("span", { class: "who" }, me?.email || "")),
      h("button", { class: "nav btn ghost", type: "button", onclick: logout, title: "Se déconnecter" }, icon("door", 18), h("span", { class: "lbl" }, "Se déconnecter"))));
  const main = h("main", { class: "main", id: "main", tabindex: -1 });
  // append natif + valeurs vides ignorées (un bloc conditionnel absent ne doit pas afficher « null »)
  main.append = (...kids) => Element.prototype.append.apply(main, kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
  const tabs = h("nav", { class: "tabbar", "aria-label": "Navigation" },
    TABS.map(([key, href, ic, label]) => h("a", { href, "aria-current": key === active ? "page" : null }, icon(ic, 22), label)));
  return { root: h("div", { class: "app" }, navEl, main, tabs), main };
}

let cleanup = null;
async function render() {
  if (cleanup) { try { cleanup(); } catch { /* page déjà quittée */ } cleanup = null; }
  const path = (location.hash.replace(/^#/, "") || "/").split("?")[0];
  const root = document.getElementById("app");
  if (path === "/connexion" || path === "/inscription") {
    cleanup = await authPage(root, path === "/inscription" ? "register" : "login");
    return;
  }
  if (!session.token && !(await refresh())) { location.hash = "#/connexion"; return; }
  if (!session.me) {
    try { await loadMe(); } catch { location.hash = "#/connexion"; return; }
  }
  if (session.me.must_enroll_passkey || session.me.amr.includes("recovery") ||
      ((session.me.roles.includes("admin") || session.me.roles.includes("superadmin")) && !session.me.amr.includes("webauthn"))) {
    cleanup = await authPage(root, "enroll");
    return;
  }
  const hit = ROUTES.map(([rx, fn, key]) => [path.match(rx), fn, key]).find(([m]) => m);
  const [m, page, key] = hit || [null, null, null];
  const { root: shellEl, main } = shell(key);
  clear(root, shellEl);
  if (!page) { main.append(h("h1", {}, "Page introuvable")); return; }
  if (key?.startsWith("admin") && !ADMIN_MODE) {
    main.append(h("h1", {}, "Administration"), h("p", { class: "muted" }, "L'espace d'administration s'ouvre uniquement par son adresse dédiée, depuis le réseau de l'entreprise."));
    return;
  }
  connectLive();
  try {
    cleanup = await page(main, ...m.slice(1));
  } catch (e) {
    main.append(h("div", { class: "note bad", role: "alert" }, e.message || "Erreur."));
  }
  main.focus({ preventScroll: true });
  refreshAlertCount();
}

async function refreshAlertCount() {
  const el = document.getElementById("nav-alerts");
  if (!el || !session.can("net:read")) return;
  try {
    const [al, det] = await Promise.all([get("/reseau/alerts"), get("/reseau/detections")]);
    const n = al.length + det.length;
    el.replaceChildren(n ? h("span", { class: "tag bad" }, String(n)) : "");
  } catch { /* hors ligne */ }
}

export function go(hash) { if (location.hash === hash) render(); else location.hash = hash; }

applyTheme(readTheme());
window.addEventListener("hashchange", render);
onLive((ev) => { if (["alert", "alert_closed", "detection"].includes(ev.type)) refreshAlertCount(); });
render();
