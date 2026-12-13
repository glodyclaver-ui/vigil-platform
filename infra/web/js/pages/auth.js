// Connexion : mot de passe -> code e-mail (5 min, usage unique) -> visage (WebAuthn). Inscription. Enregistrement du visage.
import { ApiError, faceCreate, faceError, faceGet, loadMe, logout, post, session, setSession, stepUp, webauthnSupported } from "../api.js";
import { clear, faceHero, field, h, icon, note } from "../dom.js";

function frame(root, ...content) {
  clear(root, h("main", { class: "auth" }, h("div", { class: "auth-card" },
    h("div", { class: "brand" }, h("span", { class: "logo" }, icon("face", 22)), h("span", {}, "Vigil")), ...content)));
}

function steps(n, of = 3) { return h("div", { class: "steps", "aria-hidden": "true" }, [...Array(of)].map((_, i) => h("span", { class: i < n ? "on" : "" }))); }

async function finish(res) {
  setSession(res.access_token);
  await loadMe();
  location.hash = "#/";
}

export async function authPage(root, mode) {
  if (mode === "register") return register(root);
  if (mode === "enroll") return enroll(root);
  return login(root);
}

function login(root) {
  const email = h("input", { type: "email", autocomplete: "username webauthn", required: true });
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  const msg = h("div", { "aria-live": "polite" });
  const submit = h("button", { class: "btn primary big", type: "submit" }, "Continuer");
  const faceBtn = h("button", { class: "btn big", type: "button", onclick: faceLogin, hidden: !webauthnSupported() },
    icon("face", 20), "Me connecter avec mon visage");

  async function faceLogin() {
    msg.replaceChildren();
    try {
      const { flow_id, options } = await post("/auth/webauthn/login/options");
      const credential = await faceGet(options);
      next(await post("/auth/webauthn/flow/verify", { flow_id, credential }));
    } catch (e) { msg.append(note(e instanceof ApiError ? e.message : faceError(e), "bad")); }
  }

  async function next(res) {
    if (res.access_token) return finish(res);
    if (res.next === "otp" && res.method === "recovery") return recoveryStep(root, res, next);
    if (res.next === "otp") return codeStep(root, res, next);
    if (res.next === "webauthn") return faceStep(root, res, next);
    throw new Error("Parcours inattendu.");
  }

  frame(root, h("div", {}, h("h1", {}, "Connexion"), h("p", { class: "muted" }, "Mot de passe, puis code reçu par e-mail, puis votre visage.")),
    steps(1),
    h("form", { class: "form", onsubmit: async (ev) => {
      ev.preventDefault(); msg.replaceChildren(); submit.disabled = true;
      try { await next(await post("/auth/login", { email: email.value.trim(), password: pw.value })); }
      catch (e) { msg.append(note(e.status === 429 || e.status === 423 ? e.message : e.message || "Identifiants incorrects.", "bad")); }
      finally { submit.disabled = false; pw.value = ""; }
    } }, field("Adresse e-mail", email), field("Mot de passe", pw), msg, submit),
    h("div", { class: "row" }, h("hr", { class: "sep spacer" }), h("span", { class: "muted small" }, "ou"), h("hr", { class: "sep spacer" })),
    faceBtn,
    h("p", { class: "muted small" }, "Pas encore de compte ? ", h("a", { href: "#/inscription" }, "Créer un compte")),
    h("p", { class: "faint small" }, "Après 3 essais ratés, le compte et l'adresse sont bloqués temporairement."));
  setTimeout(() => email.focus(), 30);
}

// « Essayer une autre méthode » (comme chez Google)
const METHOD = { email: ["mail", "Recevoir un code par e-mail"], totp: ["screen", "Code de mon application d'authentification"],
                 recovery: ["shield", "Utiliser un code de secours"] };
function otherWays(res, next, current) {
  const others = (res.methods || []).filter((m) => m !== current);
  if (!others.length) return null;
  const box = h("div", { class: "stack", hidden: true }, others.map((m) => h("button", { class: "btn", type: "button", onclick: async () => {
    try { next(await post("/auth/flow/method", { flow_id: res.flow_id, method: m })); }
    catch (e) { box.append(note(e.message, "bad")); }
  } }, icon(METHOD[m][0], 18), METHOD[m][1])));
  return h("div", { class: "stack" }, h("button", { class: "btn ghost", type: "button", onclick: () => { box.hidden = !box.hidden; } }, "Essayer une autre méthode"), box);
}

function recoveryStep(root, res, next) {
  const code = h("input", { class: "otp", autocomplete: "off", maxlength: 12, placeholder: "XXXX-XXXX", "aria-label": "Code de secours" });
  const msg = h("div", { "aria-live": "polite" });
  frame(root, h("div", {}, h("h1", {}, "Code de secours"),
      h("p", { class: "muted" }, "Un des 10 codes notés lors de leur création. Chaque code ne sert qu'une fois. La session ouverte sera limitée : "
        + "elle sert à enregistrer votre nouveau téléphone (visage ou application).")),
    h("form", { class: "form", onsubmit: async (ev) => {
      ev.preventDefault(); msg.replaceChildren();
      try { next(await post("/auth/recovery/verify", { flow_id: res.flow_id, code: code.value })); }
      catch (e) { msg.append(note(e.detail?.message || e.message, "bad")); code.value = ""; }
    } }, code, msg, h("button", { class: "btn primary big", type: "submit" }, "Valider le code de secours")),
    otherWays(res, next, "recovery"), h("button", { class: "btn ghost", type: "button", onclick: () => login(root) }, "Recommencer"));
  setTimeout(() => code.focus(), 30);
}

function codeStep(root, res, next) {
  const flowId = res.flow_id, app = res.method === "totp";
  const code = h("input", { class: "otp", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, required: true,
                            "aria-label": "Code à 6 chiffres" });
  const msg = h("div", { "aria-live": "polite" });
  const btn = h("button", { class: "btn primary big", type: "submit" }, "Vérifier le code");
  frame(root, h("div", {}, h("h1", {}, app ? "Code de l'application" : "Code de vérification"),
      h("p", { class: "muted" }, app ? "Ouvrez votre application d'authentification (Google Authenticator, Microsoft Authenticator…) et saisissez le code Vigil à 6 chiffres."
        : "Un code à 6 chiffres vient d'être envoyé par e-mail. Il est valable 5 minutes et ne sert qu'une fois.")),
    steps(2),
    h("form", { class: "form", onsubmit: async (ev) => {
      ev.preventDefault(); msg.replaceChildren(); btn.disabled = true;
      try { await next(await post("/auth/otp/verify", { flow_id: flowId, code: code.value.trim() })); }
      catch (e) {
        const left = e.detail?.attempts_left;
        msg.append(note(left !== undefined ? `Code incorrect. Encore ${left} essai(s).` : e.detail?.message || e.message, "bad"));
        if (e.status === 401 && left === undefined && !app) setTimeout(() => login(root), 2500);
      } finally { btn.disabled = false; code.value = ""; }
    } }, code, msg, btn),
    otherWays(res, next, res.method),
    h("button", { class: "btn ghost", type: "button", onclick: () => login(root) }, "Recommencer"));
  setTimeout(() => code.focus(), 30);
}

function faceStep(root, res, next) {
  const flowId = res.flow_id;
  const msg = h("div", { "aria-live": "polite" });
  const hero = h("div", {}, faceHero(false));
  const btn = h("button", { class: "btn primary big", type: "button", onclick: async () => {
    msg.replaceChildren(); btn.disabled = true; hero.replaceChildren(faceHero(true));
    try {
      const { options } = await post("/auth/webauthn/flow/options", { flow_id: flowId });
      next(await post("/auth/webauthn/flow/verify", { flow_id: flowId, credential: await faceGet(options) }));
    } catch (e) { msg.append(note(e instanceof ApiError ? e.message : faceError(e), "bad")); hero.replaceChildren(faceHero(false)); }
    finally { btn.disabled = false; }
  } }, icon("face", 20), "Vérifier mon visage");
  frame(root, h("div", {}, h("h1", {}, "Reconnaissance faciale"),
      h("p", { class: "muted" }, "Dernière étape : votre appareil vérifie votre visage (Face ID, Windows Hello…). Votre visage ne quitte jamais l'appareil.")),
    steps(3), hero, msg, btn,
    (res.methods || []).includes("recovery") ? h("button", { class: "btn ghost", type: "button", onclick: async () => {
      try { next(await post("/auth/flow/method", { flow_id: flowId, method: "recovery" })); } catch (e) { msg.append(note(e.message, "bad")); }
    } }, "Appareil perdu ? Utiliser un code de secours") : null,
    h("button", { class: "btn ghost", type: "button", onclick: () => login(root) }, "Recommencer"));
  btn.focus();
}

function register(root) {
  const email = h("input", { type: "email", autocomplete: "email", required: true });
  const name = h("input", { autocomplete: "name", maxlength: 120 });
  const pw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const msg = h("div", { "aria-live": "polite" });
  frame(root, h("div", {}, h("h1", {}, "Créer un compte"), h("p", { class: "muted" }, "Vous enregistrerez votre visage à la première connexion.")),
    h("form", { class: "form", onsubmit: async (ev) => {
      ev.preventDefault(); msg.replaceChildren();
      try {
        const r = await post("/auth/register", { email: email.value.trim(), password: pw.value, display_name: name.value.trim() });
        msg.append(note(r.detail + " Vous pouvez maintenant vous connecter.", "ok", "check"));
      } catch (e) {
        const list = e.detail?.password;
        msg.append(note(Array.isArray(list) ? list.join(" ") : e.message, "bad"));
      }
    } }, field("Adresse e-mail", email), field("Nom affiché (facultatif)", name),
      field("Mot de passe", pw, "12 caractères au moins ; une phrase de plusieurs mots est idéale."), msg,
      h("button", { class: "btn primary big", type: "submit" }, "Créer mon compte")),
    h("p", { class: "muted small" }, h("a", { href: "#/connexion" }, "J'ai déjà un compte")));
}

function enroll(root) {
  const me = session.me;
  const admin = me.roles.includes("admin") || me.roles.includes("superadmin");
  const hasFace = !me.must_enroll_passkey;
  const msg = h("div", { "aria-live": "polite" });
  const recovering = me.amr.includes("recovery");
  if (hasFace && admin && !recovering) {
    frame(root, h("h1", {}, "Reconnaissance faciale requise"),
      note("Les comptes administrateurs doivent ouvrir leur session avec leur visage. Reconnectez-vous et validez avec votre visage.", "warn"),
      h("button", { class: "btn primary big", onclick: logout }, "Me reconnecter"));
    return;
  }
  const btn = h("button", { class: "btn primary big", type: "button", onclick: async () => {
    msg.replaceChildren(); btn.disabled = true;
    try {
      const opts = await post("/auth/webauthn/register/options");
      const credential = await faceCreate(opts);
      try {
        await post("/auth/webauthn/register/verify", { credential, name: navigator.platform || "Mon appareil" });
      } catch (e) {
        if (e.status !== 403) throw e;
        const t = await stepUp("factors:add", "");
        if (!t) throw new Error("Ajout annulé.");
        await post("/auth/webauthn/register/verify", { credential, name: "Mon appareil" }, { headers: { "X-Step-Up": t } });
      }
      await loadMe();
      if (admin || recovering) { msg.append(note("Visage enregistré. Reconnectez-vous maintenant avec votre visage.", "ok", "check")); setTimeout(logout, 1800); }
      else { location.hash = "#/"; window.dispatchEvent(new HashChangeEvent("hashchange")); }   // même adresse : forcer l'affichage
    } catch (e) { msg.append(note(e instanceof ApiError ? e.message : faceError(e), "bad")); }
    finally { btn.disabled = false; }
  } }, icon("face", 20), "Enregistrer mon visage");
  frame(root, recovering ? note("Session ouverte avec un code de secours : enregistrez le visage de votre nouvel appareil, puis reconnectez-vous.", "warn", "shield") : "",
    h("div", {}, h("h1", {}, "Enregistrez votre visage"),
      h("p", { class: "muted" }, "Vigil utilise la reconnaissance faciale de votre appareil (passkey). Elle remplace les codes à chaque connexion "
        + "et valide les actions sensibles. Votre visage reste dans l'appareil : Vigil ne reçoit qu'une signature.")),
    faceHero(false), msg, btn, webauthnSupported() ? null : note("Ce navigateur ne gère pas les passkeys.", "bad"),
    h("button", { class: "btn ghost", onclick: logout }, "Se déconnecter"));
}
