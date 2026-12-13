// Accès aux API de Vigil.
// - Jeton d'accès (15 min) gardé EN MÉMOIRE uniquement : ni localStorage ni sessionStorage (vol par XSS).
// - Renouvellement par le cookie HttpOnly / Secure / SameSite=Strict (invisible pour ce script).
// - Le serveur décide de tout : l'interface ne fait qu'afficher ce qu'il autorise.
import { dialog, faceHero, field, h, icon, note } from "./dom.js";

const state = { token: null, me: null, refreshing: null, listeners: new Set() };
export const session = {
  get me() { return state.me; },
  get token() { return state.token; },
  can: (perm) => !!state.me && state.me.permissions.includes(perm),
  onChange(fn) { state.listeners.add(fn); },
};

export class ApiError extends Error {
  constructor(status, detail, headers) {
    super(typeof detail === "string" ? detail : detail?.message || "Erreur.");
    this.status = status; this.detail = detail; this.headers = headers;
  }
}

function setToken(t) { state.token = t; }

async function raw(method, path, body, headers = {}) {
  const init = { method, headers: { Accept: "application/json", ...headers }, credentials: "same-origin" };
  if (state.token) init.headers.Authorization = `Bearer ${state.token}`;
  if (body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
  const res = await fetch(path, init);
  const type = res.headers.get("content-type") || "";
  const data = res.status === 204 ? null : type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new ApiError(res.status, data?.detail ?? data, res.headers);
  return data;
}

export async function refresh() {
  if (!state.refreshing) {
    state.refreshing = raw("POST", "/auth/refresh").then((t) => { setToken(t.access_token); return true; })
      .catch(() => { setToken(null); return false; }).finally(() => { state.refreshing = null; });
  }
  return state.refreshing;
}

export async function loadMe() {
  state.me = await raw("GET", "/auth/me");
  for (const fn of state.listeners) fn(state.me);
  return state.me;
}

/**
 * Appel d'API. Gère : jeton expiré (renouvellement puis nouvel essai), visage exigé, double validation.
 * opts.stepup = cible de la double validation si le serveur la demande (ex. "ranges", "restore:<id>:<v>").
 */
export async function api(method, path, body, opts = {}) {
  try {
    return await raw(method, path, body, opts.headers);
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    if (e.status === 401 && !opts.retried && path !== "/auth/refresh" && (await refresh())) {
      return api(method, path, body, { ...opts, retried: true });
    }
    if (e.status === 401 && !path.startsWith("/auth/")) { location.hash = "#/connexion"; }
    const action = e.headers?.get("x-step-up-required");
    if (e.status === 403 && action && opts.stepup !== undefined && !opts.stepped) {
      const token = await stepUp(action, opts.stepup, opts.why);
      if (!token) throw new ApiError(499, "Double validation annulée.");
      return api(method, path, body, { ...opts, stepped: true, headers: { ...(opts.headers || {}), "X-Step-Up": token } });
    }
    if (e.status === 403 && e.headers?.get("x-passkey-required")) {
      throw new ApiError(403, "Cette action exige une session ouverte avec la reconnaissance faciale : déconnectez-vous puis reconnectez-vous avec votre visage.");
    }
    throw e;
  }
}

export const get = (p, o) => api("GET", p, undefined, o);
export const post = (p, b, o) => api("POST", p, b ?? {}, o);
export const put = (p, b, o) => api("PUT", p, b, o);
export const patch = (p, b, o) => api("PATCH", p, b, o);
export const del = (p, o) => api("DELETE", p, undefined, o);

export async function download(path, filename, opts = {}) {
  const run = async (headers) => {
    const res = await fetch(path, { headers: { Authorization: `Bearer ${state.token}`, ...headers }, credentials: "same-origin" });
    if (res.status === 403 && res.headers.get("x-step-up-required") && !headers["X-Step-Up"]) {
      const t = await stepUp(res.headers.get("x-step-up-required"), opts.stepup, opts.why);
      if (!t) return;
      return run({ "X-Step-Up": t });
    }
    if (!res.ok) throw new ApiError(res.status, (await res.json().catch(() => ({}))).detail || "Téléchargement refusé.");
    const url = URL.createObjectURL(await res.blob());
    const a = h("a", { href: url, download: filename });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  return run({});
}

export async function logout() {
  try { await raw("POST", "/auth/logout"); } catch { /* déjà fermée */ }
  setToken(null); state.me = null;
  location.hash = "#/connexion";
}

export function setSession(accessToken) { setToken(accessToken); }

// ---------------------------------------------------------------- WebAuthn (Face ID, Windows Hello, empreinte…)
const b64u = {
  dec(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
           return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer; },
  enc(buf) { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
             return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); },
};

export function webauthnSupported() { return !!window.PublicKeyCredential; }

export async function faceGet(options) {
  const o = structuredClone(options);
  o.challenge = b64u.dec(o.challenge);
  for (const c of o.allowCredentials || []) c.id = b64u.dec(c.id);
  const cred = await navigator.credentials.get({ publicKey: o });
  const r = cred.response;
  return { id: cred.id, rawId: b64u.enc(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment,
           clientExtensionResults: cred.getClientExtensionResults(),
           response: { clientDataJSON: b64u.enc(r.clientDataJSON), authenticatorData: b64u.enc(r.authenticatorData),
                       signature: b64u.enc(r.signature), userHandle: r.userHandle ? b64u.enc(r.userHandle) : null } };
}

export async function faceCreate(options) {
  const o = structuredClone(options);
  o.challenge = b64u.dec(o.challenge);
  o.user.id = b64u.dec(o.user.id);
  for (const c of o.excludeCredentials || []) c.id = b64u.dec(c.id);
  const cred = await navigator.credentials.create({ publicKey: o });
  const r = cred.response;
  return { id: cred.id, rawId: b64u.enc(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment,
           clientExtensionResults: cred.getClientExtensionResults(),
           response: { clientDataJSON: b64u.enc(r.clientDataJSON), attestationObject: b64u.enc(r.attestationObject),
                       transports: r.getTransports ? r.getTransports() : [] } };
}

export function faceError(e) {
  if (e?.name === "NotAllowedError") return "Reconnaissance faciale annulée ou expirée.";
  if (e?.name === "InvalidStateError") return "Ce visage (cet appareil) est déjà enregistré.";
  if (e?.name === "SecurityError") return "Le navigateur refuse : ouvrez Vigil par son adresse officielle, en HTTPS.";
  return e?.message || "Reconnaissance faciale impossible.";
}

// ---------------------------------------------------------------- double validation (code + visage)
const ACTIONS = {
  "net:config": "modifier la configuration réseau", "bak:restore": "modifier un équipement (restauration ou déploiement)",
  "bak:download": "télécharger une configuration", "roles:write": "changer des droits", "users:delete": "supprimer un compte",
  "policy:write": "changer la politique de sécurité", "factors:add": "ajouter un visage (passkey)",
};

export async function stepUp(action, target = "", why = "", method = "") {
  let flow;
  try {
    flow = await raw("POST", "/auth/stepup/start", { action, target, method });
  } catch (e) {
    await dialog((close) => [h("h2", {}, "Double validation impossible"), note(e.message, "bad"),
      h("div", { class: "dlg-actions" }, h("button", { class: "btn primary", onclick: () => close() }, "Fermer"))]);
    return null;
  }
  const result = await dialog((close) => {
    const code = h("input", { class: "otp", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, pattern: "\\d{6}",
                              "aria-label": "Code à 6 chiffres reçu par e-mail", required: true });
    const msg = h("div", { "aria-live": "polite" });
    const needFace = flow.required.includes("webauthn");
    const go = h("button", { class: "btn primary big", type: "submit" }, icon("face", 20), needFace ? "Valider avec mon visage" : "Valider");
    const form = h("form", { class: "form", onsubmit: async (ev) => {
      ev.preventDefault();
      msg.replaceChildren();
      if (!/^\d{6}$/.test(code.value)) { code.setAttribute("aria-invalid", "true"); msg.append(note("Le code fait 6 chiffres.", "bad")); return; }
      go.disabled = true;
      try {
        const credential = needFace ? await faceGet(flow.webauthn_options) : {};
        const r = await raw("POST", "/auth/stepup/verify", { flow_id: flow.flow_id, code: code.value, credential });
        close(r.step_up_token);
      } catch (e) {
        msg.append(note(e instanceof ApiError ? e.message : faceError(e), "bad"));
        go.disabled = false;
      }
    } }, field(flow.method === "totp" ? "Code de votre application d'authentification" : "Code reçu par e-mail", code,
        flow.method === "totp" ? "Le code Vigil affiché dans l'application." : "Valable 5 minutes, utilisable une seule fois."), msg, go);
    const other = (flow.methods || []).find((m) => m !== flow.method);
    const switcher = other ? h("button", { class: "btn ghost", type: "button", onclick: async () => {
      close({ switchTo: other });
    } }, other === "totp" ? "Utiliser plutôt mon application d'authentification" : "Recevoir plutôt un code par e-mail") : "";
    setTimeout(() => code.focus(), 50);
    return [h("div", { class: "row" }, icon("face", 22), h("h2", {}, "Double validation")),
      h("p", { class: "muted" }, `Pour ${ACTIONS[action] || action}${why ? ` : ${why}` : ""}. ` +
        (flow.method === "totp" ? "Saisissez le code de votre application d'authentification." : `Un code vient d'être envoyé à ${session.me?.email || "votre adresse"}.`)),
      faceHero(false), form, switcher,
      h("div", { class: "dlg-actions" }, h("button", { class: "btn ghost", type: "button", onclick: () => close(null) }, "Annuler"))];
  });
  return result?.switchTo ? stepUp(action, target, why, result.switchTo) : result;
}
