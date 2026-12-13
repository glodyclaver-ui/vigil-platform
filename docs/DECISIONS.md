# Décisions d'architecture — Vigil

Décisions figées après discussion (12/12/2026). Chaque nouvelle fonctionnalité doit les respecter.

## Principes transverses

| N° | Décision | Pourquoi |
|---|---|---|
| D1 | **Deux comptes par équipement** : un compte *lecture* (supervision, découverte, sauvegarde) et un compte *modification* (restauration, déploiement, blocage de port). Le compte de modification est rangé à part dans le coffre et utilisable uniquement après double validation (code + visage). | Un vol des accès de lecture ne permet de rien casser. |
| D2 | **Seul le conteneur collecteur touche le réseau.** L'API web n'a aucune route vers les équipements ; la base des comptes n'est pas joignable depuis le collecteur. | Netmiko/SNMP est la partie la plus exposée ; on la confine. |
| D3 | **Toute donnée venant d'un équipement est non fiable** (noms LLDP/CDP, descriptions, bannières, sorties de commandes) : longueur bornée, caractères filtrés, échappement à l'affichage. | Empêche le XSS et l'injection par un équipement piégé. |
| D4 | **Plages autorisées** : Vigil ne se connecte qu'aux adresses des plages définies par l'administrateur. Refus systématique de 127.0.0.0/8, 169.254.0.0/16, des adresses publiques et de Vigil lui-même. | Empêche de faire se connecter Vigil n'importe où (SSRF). |
| D5 | **Identifiants uniquement via des profils d'accès du coffre** ; aucun écran ne demande de taper un mot de passe d'équipement en dehors de la création du profil. Chiffrement par enveloppe, jamais dans les journaux. | Rien en clair qui transite ou se retrouve dans un log. |
| D6 | **Clé SSH obligatoire** pour tout accès automatisé ; mot de passe SSH accepté seulement pour l'ajout manuel d'un équipement isolé, jamais en découverte. | Un faux équipement ne récupère rien d'utilisable. |
| D7 | **Premier contact (TOFU)** : empreinte SSH confirmée avant enregistrement, puis toute autre clé refusée. Limite assumée et documentée. | Protection contre l'interception, sans prétendre plus. |
| D8 | **Rien d'automatique qui modifie** : découverte, détection et conformité *proposent* ; un humain valide. | Pas d'auto-déni de service. |
| D9 | **Longues opérations = tâches en arrière-plan** (identifiant de tâche, progression en direct, annulation, délais et quotas). | Pas de requête HTTP qui expire ; pas d'emballement. |
| D10 | **Audit** de chaque lancement, résultat et validation dans le journal chaîné. | Traçabilité. |

## Étape 2 — Vigil Réseau (lecture seule)

- Inventaire commun : formulaire, import CSV, découverte de sous-réseau, **découverte par rebond LLDP/CDP**.
- Découverte par rebond :
  - `POST /reseau/inventaire/decouvertes` → 202 + identifiant de tâche ; progression par WebSocket ; `DELETE` pour annuler.
  - Point de départ : un équipement déjà dans l'inventaire (ou adresse + profil d'accès).
  - SNMPv3 LLDP-MIB / CISCO-CDP-MIB en priorité ; SSH + TextFSM en secours.
  - Profondeur 1 par défaut, 3 maximum ; 200 équipements maximum ; délai par équipement ; connexions simultanées limitées.
  - Anti-boucle par **Chassis ID** (puis numéro de série), pas par adresse IP.
  - Au-delà du premier saut : connexion à un voisin seulement s'il est dans les plages autorisées et avec clé SSH ; sinon il est affiché « vu, non interrogé ».
  - Adresse de gestion absente → état « adresse à compléter ».
  - Lancer : permission `net:discover` + visage vérifié récemment. Enregistrer : double validation liée à la liste exacte des équipements cochés.
  - Chaque découverte est conservée → alimente la carte **Topologie** et la comparaison entre deux dates.
- Sonde passive (conteneur dédié, seule capacité `NET_RAW`, en-têtes uniquement, aucun contenu, aucun accès base) : nouveaux appareils, usurpation ARP, DHCP pirate. Position du port déduite des tables MAC des switchs (SNMP BRIDGE-MIB).
- Boucles détectées par SNMP (changements de topologie STP, tempêtes de diffusion).
- Écrans : carte sur ordinateur et tablette ; **liste groupée** (+ mini-carte) sur téléphone ; thèmes sombre et clair.

### Livré à l'étape 2 (12/12/2026) et constats de la revue

- Livré : inventaire (ajout un par un avec test de connexion), coffre, profils d'accès, plages autorisées,
  supervision (latence, débits, panne après 3 relevés manqués, latence > 100 ms), alertes + e-mail / Telegram /
  Discord, flux en direct, découverte LLDP par rebond, import avec empreintes, carte topologique, labo virtuel.
- Compléments livrés ensuite : import CSV, balayage de sous-réseau, CDP, sonde passive (ARP, DHCP) avec
  localisation par la table MAC, détection de boucles (STP), cartes relues toutes les 10 min et comparées.
- **Défauts trouvés par l'essai de bout en bout et corrigés** : (1) client SNMPv3 bloqué après le redémarrage
  d'un équipement (identité SNMPv3 en cache) → moteur recréé et nouvel essai ; (2) sonde à l'écoute sur la
  mauvaise interface (ordre non garanti) → interface choisie d'après son adresse ; (3) appareil ajouté à
  l'inventaire resté « inconnu » → signalement refermé ; (4) même équipement compté deux fois sur la carte
  (CDP + châssis) → identité unique.
- La sonde tourne en root avec la seule capacité NET_RAW (Docker ne transmet pas de capacité à un autre
  utilisateur), disque en lecture seule, sans accès à la base ni aux identifiants.
- **Faille trouvée et corrigée pendant l'essai de bout en bout** : la connexion SSH passait `known_hosts=None`,
  ce qui, dans asyncssh, désactive toute vérification de la clé de l'équipement — l'épinglage de l'empreinte
  confirmée n'était donc jamais appliqué. Corrigé (`known_hosts=()` + validation par l'empreinte), prouvé contre
  un équipement du labo (mauvaise empreinte → `HostKeyNotVerifiable`) et verrouillé par un test de non-régression.
- Plages autorisées limitées à un /16 (IPv4) : une plage doit désigner un site, pas tout un bloc privé.
- Caractères invisibles du nettoyage écrits en séquences d'échappement (signalé par bandit, risque « Trojan Source »).

## Étape 3 — Vigil Sauvegardes

**Livrée** (12/12/2026) : voir `services/sauvegardes/README.md`. Choix précisés pendant le développement :

- Même image et même inventaire que Vigil Réseau, API dans un conteneur séparé ; le collecteur reste le seul à toucher les équipements.
- Texte complet scellé dans le coffre (contexte `backup:<id>`) ; l'API ne manipule que la version masquée, y compris pour l'aperçu d'un déploiement.
- Empreinte des secrets masqués par HMAC (clé serveur), pas par simple hachage : un secret faible (« public ») ne peut pas être retrouvé.
- Approuver un déploiement exige `bak:approve` ET `bak:restore`, la double validation de l'approbateur, et qu'il ne soit pas l'auteur.
- Équipements du labo « provisionnés » : la migration prépare leurs clés d'hôte SSH, donc leurs empreintes sont connues d'avance ; ailleurs, l'empreinte se confirme après un test (`POST /reseau/devices/{id}/fingerprint`, code + visage).
- Défaut trouvé par l'essai de bout en bout : « sauvegarder maintenant » un équipement précis plantait (test unitaire manquant) ; corrigé et couvert.


- Sauvegardes, versions, comparaison, restauration, conformité (dont DHCP snooping et DAI activés).
- Déploiement de masse : modèles et commandes interdites ; aperçu calculé (présenté comme une prévision) ; **équipement test puis lots de 5**, arrêt à la première erreur ; **retour arrière par minuteur côté équipement** (`commit confirmed`, `configure terminal revert timer`) ; code + visage + **approbation d'un second administrateur**.

## Feuille de route (après l'étape 5)

- Blocage de port depuis une alerte (jamais sur un lien entre équipements réseau ; « NAC simplifié », pas du 802.1X).
- Rotation des secrets : d'abord ceux de Vigil (clé SSH, clés SNMPv3), puis optionnellement les comptes d'équipement, avec compte de secours non géré par Vigil.
- Comptes nominatifs via TACACS+/RADIUS.

## Modules 4 et 5 — Vigil Parc et Vigil Accès (décidé le 12/12/2026)

| N° | Décision | Pourquoi |
|---|---|---|
| D11 | **Trois livrables** : (1) *Vigil* (sécurité, réseau, sauvegardes) autonome ; (2) *Vigil Gestion* (Parc + Accès) autonome, dans son propre dossier, avec son propre zip et son propre docker compose ; (3) *Vigil Suite*, l'assemblage des deux en tout-en-un. Chaque projet fonctionne entièrement sans l'autre ; les fonctions croisées (appareil réseau absent de l'inventaire, port du switch sur la fiche d'un PC, départ qui coupe le VPN) ne s'activent que dans la Suite et se désactivent proprement sinon. | Présentables séparément dans le portfolio, et combinables pour qui le veut. |
| D12 | **Connexion standard OpenID Connect.** Le service de connexion (Vigil Sécurité) est un composant réutilisable : chaque projet autonome embarque sa propre instance ; dans la Suite, une seule instance sert tous les modules (connexion unique). Vigil Gestion accepte aussi un autre fournisseur OIDC (Keycloak, Entra ID) par simple configuration. | Pas de deuxième système de connexion à écrire et à sécuriser. |
| D13 | **Java 21 + Spring Boot 3** (Spring Security en serveur de ressources, JPA/Hibernate, migrations Flyway, validation Bean Validation), **MySQL 8** (comme demandé dans le cahier des charges). | Deuxième langage majeur dans le portfolio ; MySQL est plus léger que SQL Server dans Docker. |
| D14 | **Connecteur annuaire en Python (ldap3), dans son propre conteneur**, seul détenteur du compte de service. Compte de service délégué sur les unités d'organisation des employés uniquement, jamais administrateur du domaine. LDAPS obligatoire. | Même principe que le collecteur réseau (D2). |
| D15 | **Annuaire de démo : Samba AD** en conteneur (vrai Active Directory, LDAPS, unités d'organisation et groupes pré-remplis). | Plus crédible qu'OpenLDAP pour un recruteur. |
| D16 | **Aucun mot de passe envoyé** : compte créé désactivé, activé à la date d'arrivée, code d'activation à usage unique remis par le manager, deuxième facteur obligatoire au premier jour. | Le mot de passe par e-mail est la première cible du hameçonnage. |
| D17 | **Groupes uniquement via des profils métier** validés par l'informatique ; **liste interdite codée en dur** (Domain Admins, Enterprise Admins, Schema Admins, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners). | Un compte RH piraté ne peut pas fabriquer un administrateur. |
| D18 | **Quatre yeux** : RH demande, manager valide, informatique approuve les accès sensibles ; personne ne valide sa propre demande. Départ immédiat possible. | Séparation des tâches. |
| D19 | **Arrivée, changement de poste et départ** (pas seulement arrivée/départ), rapprochement quotidien annuaire ↔ RH, revue des accès trimestrielle. | Empêche l'accumulation de droits et les comptes orphelins. |
| D20 | **RGPD** : données minimales, durées de conservation, pseudonymisation du journal au-delà de la durée légale, aucun secret dans les détails du journal. | Données de salariés. |

Ordre de réalisation : étapes 2 à 5 de Vigil d'abord ; **analyse (MCD, cas d'utilisation, séquence, états) et maquettes** de Vigil Gestion dès maintenant ; code en **étape 6 (Parc)** et **étape 7 (Accès)** ; **étape 8 : Vigil Suite** (assemblage, accueil à cinq modules, fonctions croisées).


## Étape 4 — Interface web et autres méthodes de connexion

**Livrée** (12/12/2026).

- Interface en HTML, CSS et JavaScript modulaire, **sans framework ni dépendance** : rien à auditer, CSP la plus stricte
  (`script-src 'self'`, aucun script ni style en ligne). Le DOM est construit sans `innerHTML` : toute donnée reçue est du texte.
- Jeton d'accès gardé **en mémoire** uniquement ; renouvellement par le cookie HttpOnly. Le thème est la seule chose stockée dans le navigateur.
- Le flux en direct (WebSocket) reçoit le jeton dans son premier message (jamais dans l'URL) et vérifie l'origine.
- L'espace d'administration n'apparaît que sur son adresse dédiée (filtrée par IP par Caddy) ; le serveur revérifie tout.
- **Autres méthodes, comme chez Google** : application d'authentification (TOTP, RFC 6238) et codes de secours. « Essayer une autre
  méthode » à la connexion et à la double validation. Selon la RFC 8176, un code d'application est un `otp` : les règles existantes
  (code + visage) restent valables. Un code de secours n'ouvre qu'une session limitée (`amr = pwd + recovery`) : aucun pouvoir
  d'administration, aucune double validation, seulement l'enregistrement d'un nouvel appareil pendant 15 minutes.
- Les administrateurs gardent l'obligation d'une **passkey** (visage, empreinte, PIN de l'appareil ou clé de sécurité) : seule méthode
  qui résiste à l'hameçonnage.
- Le certificat local doit être installé pour utiliser une passkey (le navigateur refuse WebAuthn sur un certificat inconnu) :
  `make certificat` et guide « Premier jour ».
- Défauts trouvés par l'essai dans Chromium et corrigés : erreur de syntaxe d'une page, « null » affiché pour un bloc absent,
  deux icônes incorrectes, étiquettes de ports superposées, carte non relue après un ajout ; et un utilisateur
  non administrateur restait sur la page d'enregistrement du visage après l'avoir enregistré.
