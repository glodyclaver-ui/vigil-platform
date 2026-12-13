// À propos de Vigil.
import { card, h, icon, note } from "../dom.js";
import { head } from "./reseau.js";

export async function aboutPage(main) {
  main.append(head("À propos de Vigil", "Plateforme de supervision réseau, de sauvegarde des configurations et d'authentification forte."),
    h("div", { class: "grid g2" },
      card("Auteur", h("div", { class: "stack" },
        h("p", {}, "Conçu et développé par ", h("strong", {}, "OLEKO DIOMBA Glodi-Placide"), ", dit ", h("strong", {}, "« Glody-Claver »"), "."),
        h("p", {}, h("a", { href: "https://glodyclaver-ui.github.io/glodyclaver.github.io/", target: "_blank", rel: "noopener noreferrer" },
          "glodyclaver-ui.github.io/glodyclaver.github.io")),
        h("p", { class: "muted small" }, "Projet de portfolio : architecture, sécurité (OWASP), développement et tests."))),
      card("Modules", h("ul", { class: "timeline" },
        h("li", {}, icon("face", 18), h("div", {}, h("strong", {}, "Vigil Sécurité"), h("div", { class: "muted small" }, "Mot de passe Argon2id, code e-mail ou application, reconnaissance faciale (passkeys), codes de secours, jetons 15 min, rôles vérifiés côté serveur, journal chaîné."))),
        h("li", {}, icon("radar", 18), h("div", {}, h("strong", {}, "Vigil Réseau"), h("div", { class: "muted small" }, "SNMPv3 chiffré, découverte LLDP/CDP, sonde passive, alertes, carte."))),
        h("li", {}, icon("save", 18), h("div", {}, h("strong", {}, "Vigil Sauvegardes"), h("div", { class: "muted small" }, "Versions masquées, conformité, restauration avec retour automatique, déploiement à quatre yeux.")))))),
    note("Toutes les communications passent par HTTPS (TLS 1.3 uniquement, HSTS). Aucun secret dans le code : tout est dans le fichier .env, généré à l'installation.", "", "shield"));
}
