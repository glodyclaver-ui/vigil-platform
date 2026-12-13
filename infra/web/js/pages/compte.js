// Mon compte : visages enregistrés, sessions ouvertes, historique, « ce n'était pas moi ».
import { ApiError, api, del, faceCreate, faceError, get, loadMe, post, put, session, stepUp } from "../api.js";
import { busy, card, confirmDialog, dialog, field, fmt, h, icon, note, s, table, tag, toast } from "../dom.js";
import { head } from "./reseau.js";

const ACT = { login: "Connexion", "login.password": "Mot de passe refusé", "login.otp": "Code refusé", "login.webauthn": "Visage refusé",
              stepup: "Double validation", logout: "Déconnexion", "session.close": "Session fermée", register: "Inscription",
              "passkey.add": "Visage ajouté", "account.report": "Signalement « pas moi »", "refresh.reuse_detected": "Vol de session bloqué",
              "login.totp": "Code d'application refusé", "login.recovery": "Code de secours", "factor.add": "Méthode ajoutée",
              "factor.remove": "Méthode retirée", "factor.recovery_codes": "Nouveaux codes de secours", "account.preferred": "Méthode habituelle changée" };

export async function accountPage(main) {
  const me = await loadMe();
  const [sessions, history] = await Promise.all([get("/auth/account/sessions"), get("/auth/account/history")]);
  const m = me.methods;
  main.append(head("Mon compte", `${me.email} · rôles : ${me.roles.join(", ")}`),
    card("Méthodes de connexion", h("div", { class: "stack" },
      h("p", { class: "muted small" }, "Comme chez Google : une méthode habituelle, et d'autres en secours. Chaque ajout ou retrait vous est signalé par e-mail."),
      table([
        { label: "Méthode", cell: (x) => h("span", { class: "row" }, icon(x.ic, 18), h("span", { class: "strong" }, x.name)) },
        { label: "État", cell: (x) => x.state },
        { label: "", cell: (x) => x.action || "" },
      ], [
        { ic: "face", name: "Visage, empreinte ou clé de sécurité (passkey)", state: m.passkeys ? tag(`${m.passkeys} appareil(s)`, "ok") : tag("Aucun", "warn"),
          action: h("button", { class: "btn small", onclick: addFace }, "Ajouter un appareil") },
        { ic: "screen", name: "Application d'authentification (Google Authenticator, Microsoft Authenticator…)",
          state: m.totp ? tag(m.preferred === "totp" ? "Activée · méthode habituelle" : "Activée", "ok") : tag("Non configurée"),
          action: m.totp ? h("div", { class: "row" },
              m.preferred !== "totp" ? h("button", { class: "btn small", onclick: () => setPreferred("totp") }, "En faire ma méthode habituelle") : null,
              h("button", { class: "btn small danger", onclick: removeTotp }, "Retirer")) :
            h("button", { class: "btn small primary", onclick: setupTotp }, "Configurer") },
        { ic: "mail", name: `Code par e-mail (${me.email})`, state: tag(m.preferred === "email" ? "Toujours disponible · méthode habituelle" : "Toujours disponible", "ok"),
          action: m.preferred !== "email" ? h("button", { class: "btn small", onclick: () => setPreferred("email") }, "En faire ma méthode habituelle") : null },
        { ic: "shield", name: "Codes de secours (téléphone perdu)", state: m.recovery_left ? tag(`${m.recovery_left} code(s) restant(s)`, m.recovery_left > 3 ? "ok" : "warn") : tag("Aucun", "warn"),
          action: h("button", { class: "btn small", onclick: newCodes }, m.recovery_left ? "Générer de nouveaux codes" : "Créer mes codes") },
      ]),
      session.me.roles.some((r) => r.includes("admin")) ? note("Administrateur : le visage (passkey) reste obligatoire pour ouvrir une session d'administration et pour les actions critiques. Les autres méthodes servent à vous identifier ou à récupérer votre accès.", "", "face") : null)),
    h("div", { class: "grid g2" },
      card("Mes visages (passkeys)", h("div", { class: "stack" },
        h("p", { class: "muted small" }, "Chaque appareil où vous avez enregistré votre visage. Vigil ne reçoit jamais l'image de votre visage, seulement une signature."),
        table([{ label: "Appareil", cell: (c) => h("span", { class: "row" }, icon("face", 16), c.name) }, { label: "Ajouté", cell: (c) => fmt.date(c.created_at) }],
          me.passkeys, { empty: "Aucun visage enregistré." }),
        h("div", {}, h("button", { class: "btn primary", onclick: addFace }, icon("face", 16), "Ajouter un appareil")))),
      card("Sessions ouvertes", h("div", { class: "stack" },
        table([
          { label: "Appareil", cell: (x) => h("div", {}, h("div", { class: "strong" }, x.user_agent?.slice(0, 60) || "inconnu"), h("div", { class: "muted small mono" }, x.ip)) },
          { label: "Depuis", cell: (x) => fmt.ago(x.since) },
          { label: "", cell: (x) => x.current ? tag("Cet appareil", "ok") : h("button", { class: "btn small", onclick: async () => { await del(`/auth/account/sessions/${x.session_id}`); location.reload(); } }, "Fermer") },
        ], sessions),
        h("button", { class: "btn danger", onclick: report }, icon("bang", 16), "Ce n'était pas moi")))),
    card("Mon historique", table([
      { label: "Quand", cell: (e) => fmt.date(e.ts) },
      { label: "Quoi", cell: (e) => ACT[e.action] || e.action },
      { label: "Résultat", cell: (e) => e.outcome === "success" ? tag("OK", "ok") : tag(e.outcome, "bad") },
      { label: "Depuis", cell: (e) => h("span", { class: "mono small" }, e.ip), cls: "hide-m" },
    ], history.slice(0, 40)), null, "flush"));
}

async function addFace() {
  try {
    const credential = await faceCreate(await post("/auth/webauthn/register/options"));
    try { await post("/auth/webauthn/register/verify", { credential, name: "Nouvel appareil" }); }
    catch (e) {
      if (e.status !== 403) throw e;
      const t = await stepUp("factors:add", "");    // ajouter un visage exige une preuve forte récente
      if (!t) return;
      await post("/auth/webauthn/register/verify", { credential, name: "Nouvel appareil" }, { headers: { "X-Step-Up": t } });
    }
    toast("Visage ajouté.", "ok"); location.reload();
  } catch (e) { toast(e instanceof ApiError ? e.message : faceError(e), "bad"); }
}

async function report() {
  if (!(await confirmDialog("Ce n'était pas vous ?", "Toutes vos autres sessions seront fermées immédiatement et l'équipe sécurité sera prévenue. Changez ensuite votre mot de passe.", { ok: "Fermer les autres sessions et signaler", danger: true }))) return;
  const r = await post("/auth/account/report", { reason: "unknown" });
  toast(`${r.closed ?? "Les"} autre(s) session(s) fermée(s). L'équipe sécurité est prévenue.`, "ok");
  location.reload();
}

// ---------------------------------------------------------------- autres méthodes
async function strong(call) {
  // ajouter / retirer une méthode : preuve forte récente (code + visage), demandée si le serveur l'exige
  try { return await call({}); }
  catch (e) {
    if (e.status !== 403 || e.headers?.get("x-step-up-required") !== "factors:add") throw e;
    const t = await stepUp("factors:add", "", "modifier vos méthodes de connexion");
    if (!t) throw new ApiError(499, "Annulé.");
    return call({ "X-Step-Up": t });
  }
}

function qrSvg(matrix) {
  const n = matrix.length, q = 4, size = n + q * 2;
  const svg = s("svg", { viewBox: `0 0 ${size} ${size}`, width: 220, height: 220, role: "img", "aria-label": "QR code à scanner avec l'application",
                         "shape-rendering": "crispEdges" });
  svg.append(s("rect", { width: size, height: size, fill: "#FFFFFF" }));
  matrix.forEach((row, y) => row.forEach((v, x) => { if (v) svg.append(s("rect", { x: x + q, y: y + q, width: 1, height: 1, fill: "#000000" })); }));
  return h("div", { class: "row" }, svg);
}

async function setupTotp() {
  const st = await post("/auth/account/totp/setup");
  const code = h("input", { class: "otp", inputmode: "numeric", maxlength: 6, autocomplete: "one-time-code", "aria-label": "Code à 6 chiffres" });
  const ok = await dialog((close) => [h("h2", {}, "Configurer l'application d'authentification"),
    h("ol", { class: "stack" },
      h("li", {}, "Ouvrez Google Authenticator, Microsoft Authenticator ou une application équivalente."),
      h("li", {}, "Ajoutez un compte en scannant ce QR code :"),
      qrSvg(st.qr),
      h("li", {}, "Ou saisissez cette clé à la main : ", h("span", { class: "mono" }, st.secret.match(/.{1,4}/g).join(" "))),
      h("li", {}, "Saisissez le code à 6 chiffres affiché pour « Vigil » :")),
    code,
    h("div", { class: "dlg-actions" }, h("button", { class: "btn", onclick: () => close() }, "Annuler"),
      h("button", { class: "btn primary", onclick: async (e) => {
        try { await busy(e.currentTarget, strong((hd) => api("POST", "/auth/account/totp/enable", { code: code.value.trim() }, { headers: hd }))); close(true); }
        catch (err) { if (err.status !== 499) toast(err.message, "bad"); }
      } }, "Activer"))], { wide: true });
  if (ok) { toast("Application d'authentification activée : c'est maintenant votre méthode habituelle.", "ok"); location.reload(); }
}

async function removeTotp() {
  if (!(await confirmDialog("Retirer l'application d'authentification ?", "Le code par e-mail restera disponible.", { ok: "Retirer", danger: true }))) return;
  try { await strong((hd) => api("DELETE", "/auth/account/totp", undefined, { headers: hd })); toast("Application retirée.", "ok"); location.reload(); }
  catch (e) { if (e.status !== 499) toast(e.message, "bad"); }
}

async function setPreferred(method) {
  await put("/auth/account/preferred", { method }); toast("Méthode habituelle enregistrée.", "ok"); location.reload();
}

async function newCodes() {
  let r;
  try { r = await strong((hd) => api("POST", "/auth/account/recovery-codes", {}, { headers: hd })); }
  catch (e) { if (e.status !== 499) toast(e.message, "bad"); return; }
  const text = `Vigil — codes de secours (${session.me.email})\nChaque code ne sert qu'une fois.\n\n${r.codes.join("\n")}\n`;
  await dialog((close) => [h("h2", {}, "Vos codes de secours"),
    note("Notez-les ou imprimez-les maintenant, et gardez-les hors de votre téléphone : ils ne seront plus jamais affichés. Les anciens codes ne fonctionnent plus.", "warn"),
    h("pre", { class: "code" }, r.codes.join("\n")),
    h("div", { class: "dlg-actions" },
      h("button", { class: "btn", onclick: () => navigator.clipboard.writeText(text).then(() => toast("Codes copiés.", "ok")) }, "Copier"),
      h("button", { class: "btn", onclick: () => { const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: "vigil-codes-de-secours.txt" }); document.body.append(a); a.click(); a.remove(); } }, icon("down", 16), "Télécharger"),
      h("button", { class: "btn primary", onclick: () => close() }, "Je les ai notés"))]);
  location.reload();
}
