# Présentation du projet

*Plateforme de sécurité et d'administration réseau* — Vigil v1.0 · décembre 2026 · par OLEKO DIOMBA Glodi-Placide, dit [« Glody-Claver »](https://glodyclaver-ui.github.io/glodyclaver.github.io/)


## Le projet en une page

**Vigil** est une plateforme web pour les équipes informatiques qui administrent un réseau d'entreprise. Elle réunit trois outils que l'on achète souvent séparément : la **sécurité des accès** (qui se connecte, avec quelles preuves), la **supervision du réseau** (ce qui marche, ce qui tombe, qui se branche) et la **sauvegarde des configurations** (ce qui a changé, et revenir en arrière sans risque).

Le projet a été mené comme un vrai produit : analyse, maquettes validées, décisions d'architecture écrites, code, tests automatiques, scénarios de bout en bout sur un réseau virtuel, et documentation. Tout se lance avec une commande.

| Chiffre | Valeur |
|---|---|
| Modules | 3 (Sécurité, Réseau, Sauvegardes) dans une seule interface |
| Services lancés par make up | 17 (dont 6 équipements réseau virtuels) |
| Tests automatiques | 87 (31 Sécurité, 56 Réseau et Sauvegardes), tous réussis |
| Scénarios de bout en bout | Réseau 17 étapes · Sauvegardes 10 étapes · Interface 33 écrans vérifiés dans Chromium |
| Analyse de sécurité | bandit : aucun problème · pip-audit : aucune dépendance vulnérable connue |
| Dépendances externes de l'interface | aucune (JavaScript sans framework, sans CDN, sans police externe) |

![L'accueil de Vigil, sur le réseau de démonstration.](../captures/05-accueil.png)
*L'accueil de Vigil, sur le réseau de démonstration.*


## Pourquoi ce projet

- Les identifiants volés restent la première porte d'entrée des attaques : un mot de passe seul ne suffit plus, et les codes reçus par SMS ou e-mail se font hameçonner. Vigil exige une **passkey** (visage, empreinte) pour les administrateurs.
- Les petites équipes réseau découvrent souvent une panne par les utilisateurs, un intrus jamais, et un changement de configuration fait « à la main » trop tard. Vigil surveille, détecte et localise jusqu'à la prise murale.
- Restaurer une configuration est risqué : une erreur peut couper l'accès à l'équipement. Vigil applique toute modification avec un **retour automatique** côté équipement et ne confirme qu'après vérification.


## Ce que fait Vigil


### Vigil Sécurité

- Connexion en plusieurs preuves : mot de passe (Argon2id), code à usage unique (e-mail 5 min, ou application d'authentification), visage (passkey WebAuthn/FIDO2), obligatoire pour les administrateurs.
- « Essayer une autre méthode » comme chez Google ; codes de secours en cas de téléphone perdu (session limitée).
- Blocage après 3 erreurs (compte ET adresse), jetons de 15 minutes, sessions renouvelées par cookie HttpOnly, vol de session détecté.
- Double validation (code + visage) liée à l'action et à l'objet, pour chaque action critique.
- Rôles revérifiés par le serveur à chaque requête ; journal d'audit inaltérable (chaîne d'empreintes).


### Vigil Réseau

- Supervision toutes les 5 secondes (ping, SNMPv3 chiffré), alertes par e-mail, Telegram, Discord.
- Inventaire avec test de connexion et confirmation de l'empreinte SSH ; import CSV ; balayage d'une plage.
- Carte du réseau par LLDP et CDP, relue toutes les 10 minutes et comparable à une date passée ; découverte de proche en proche.
- Sonde passive : nouvel appareil, usurpation ARP, serveur DHCP pirate, localisés sur le switch et la prise ; détection de boucles.


### Vigil Sauvegardes

- Sauvegarde automatique, versions, comparaison ; secrets toujours masqués.
- Conformité : 10 règles intégrées et règles personnelles ; changement fait hors de Vigil détecté.
- Restauration avec retour automatique ; déploiement de masse validé par un second administrateur, équipement test puis lots de 5.

![La carte du réseau de démonstration (LLDP + CDP).](../captures/09-topologie.png)
*La carte du réseau de démonstration (LLDP + CDP).*


## Architecture

```
Navigateur ──HTTPS (TLS 1.3)──► Caddy ──► Vigil Sécurité · Vigil Réseau · Vigil Sauvegardes
                                         │            │
                               PostgreSQL · Redis    Collecteur ──SNMPv3/SSH/ping──► équipements
                                                      Sonde (ARP, DHCP) ◄── réseau des équipements
```
*Le navigateur ne parle qu'à Caddy (HTTPS). Seul le collecteur est branché sur le réseau des équipements.*

| Bloc | Rôle | Ce qu'il ne peut PAS faire |
|---|---|---|
| Caddy | HTTPS TLS 1.3, HSTS, en-têtes de sécurité, interface web, filtre IP de l'espace admin | — |
| Vigil Sécurité | Comptes, connexion, jetons signés (Ed25519), rôles, journal | Joindre les équipements |
| API Réseau / Sauvegardes | Contrôle d'accès, coffre en écriture seule, demandes de tâches | Lire un identifiant d'équipement ; joindre un équipement |
| Collecteur | Seul à parler aux équipements (SNMPv3, SSH, ping) ; seul à déchiffrer le coffre | Lire les comptes utilisateurs |
| Sonde | Écoute ARP et DHCP | Accéder à la base ou aux identifiants |
| PostgreSQL | Un rôle par module, schémas séparés, journal en ajout seul | — |


## La sécurité, point par point

| Risque (OWASP) | Ce que fait Vigil |
|---|---|
| Identifiants volés, hameçonnage | Passkeys (visage) obligatoires pour les admins ; codes à usage unique ; double validation liée à l'action. |
| Force brute | Blocage compte + adresse dès 3 erreurs, paliers 1 min / 15 min / 1 h / 24 h ; temps de réponse constant. |
| Mots de passe | Argon2id, longueur minimale, refus des mots de passe connus (option), jamais en clair ni en MD5/SHA-1. |
| Sessions | Jeton 15 min en mémoire, cookie HttpOnly / Secure / SameSite=Strict, rotation, réutilisation détectée, origine vérifiée (CSRF). |
| Contrôle d'accès | Droits relus côté serveur à chaque requête ; espace admin non référencé et filtré par IP. |
| Injection SQL | Requêtes paramétrées (SQLAlchemy) partout. |
| XSS | CSP stricte (script-src 'self', aucun script ni style en ligne), interface sans innerHTML, données d'équipement nettoyées. |
| SSRF | Plages autorisées ; boucle locale, métadonnées cloud, multicast et Vigil lui-même toujours refusés. |
| Secrets | Fichier .env généré à l'installation ; coffre ECIES (X25519 + AES-256-GCM) ; l'API ne sait pas déchiffrer. |
| Interception | TLS 1.3 uniquement, HSTS ; empreinte SSH confirmée puis épinglée ; SNMPv3 authPriv uniquement. |
| Modification dangereuse | Commandes interdites, aperçu, quatre yeux, minuteur de retour arrière, arrêt à la première erreur. |
| Traçabilité | Journal chaîné par HMAC, en ajout seul (droits retirés + déclencheur) : toute altération est détectée. |


## Choix techniques

| Domaine | Choix | Pourquoi |
|---|---|---|
| Back-end | Python 3.12, FastAPI, SQLAlchemy 2 (asynchrone) | Rapide à écrire et à tester, typé, validation stricte (Pydantic). |
| Données | PostgreSQL 17, Redis 7 | Transactions, rôles, déclencheurs ; Redis pour les codes, limites et files de tâches. |
| Réseau | pysnmp (SNMPv3), asyncssh, icmplib | Asynchrone : des centaines d'équipements sans fil d'exécution par équipement. |
| Authentification | py_webauthn, PyJWT (EdDSA), argon2-cffi | Bibliothèques reconnues, aucune cryptographie « maison ». |
| Interface | HTML, CSS et JavaScript modulaire, sans framework | Aucune dépendance à auditer, CSP la plus stricte possible. |
| Déploiement | Docker Compose, Caddy | Une commande ; conteneurs non-root, disque en lecture seule, aucune capacité Linux. |
| Qualité | pytest, bandit, pip-audit, Playwright, OWASP ZAP (CI) | Chaque règle de sécurité est prouvée par un test. |


## Qualité : ce qui a été vérifié

Chaque règle de sécurité a son test automatique (par exemple : un jeton signé par une autre clé est refusé ; une double validation donnée pour une autre cible est refusée ; un fichier CSV avec une colonne de mot de passe est refusé). Trois scénarios rejouent ensuite tout le logiciel sur une plateforme neuve, par HTTPS, comme un vrai utilisateur. Leurs traces sont dans `docs/preuves`.

Ces essais ont trouvé de **vrais défauts**, corrigés et verrouillés par un test :

- la connexion SSH désactivait la vérification de la clé de l'équipement (risque d'interception) ;
- le client SNMPv3 restait bloqué après le redémarrage d'un équipement ;
- la sonde pouvait écouter la mauvaise interface réseau ;
- un même équipement apparaissait deux fois sur la carte ; un appareil ajouté restait « inconnu » ;
- « sauvegarder maintenant » un équipement précis échouait ;
- dans l'interface, une valeur vide s'affichait « null » ; deux icônes étaient incorrectes ;
- après avoir enregistré son visage, un utilisateur non administrateur restait sur la page d'enregistrement.


## Limites connues et suite

- Le labo simule des équipements Cisco avec des conteneurs Linux : les commandes de restauration et de déploiement suivent le principe Cisco/Juniper (minuteur de retour, confirmation) ; l'adaptation à chaque constructeur est un pilote à écrire.
- La sonde voit les diffusions (ARP, DHCP) ; en production, elle doit être branchée sur un port miroir.
- Premier contact SSH par confiance à la première utilisation (TOFU) : assumé, documenté, et compensé par la confirmation humaine de l'empreinte.
- Suite du portfolio : **Vigil Gestion** (parc informatique et accès, Java Spring Boot + MySQL + Active Directory), puis **Vigil Suite** réunissant les deux.


## Auteur

Conçu et développé par **OLEKO DIOMBA Glodi-Placide**, dit **« Glody-Claver »** : analyse, architecture, sécurité, développement, tests et documentation.

Portfolio : [glodyclaver-ui.github.io/glodyclaver.github.io](https://glodyclaver-ui.github.io/glodyclaver.github.io/)

![La page « À propos » de Vigil.](../captures/18-a-propos.png)
*La page « À propos » de Vigil.*

