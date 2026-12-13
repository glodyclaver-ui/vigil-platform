# Manuel d'utilisation

*Chaque écran, chaque action, pas à pas* — Vigil v1.0 · décembre 2026 · par OLEKO DIOMBA Glodi-Placide, dit [« Glody-Claver »](https://glodyclaver-ui.github.io/glodyclaver.github.io/)


## Se repérer

Vigil réunit trois modules dans une seule interface : **Sécurité** (comptes, connexion, journal), **Réseau** (supervision, inventaire, carte, alertes) et **Sauvegardes** (configurations, conformité, restauration, déploiements). Le menu de gauche n'affiche que ce que votre rôle permet ; le serveur revérifie chaque droit à chaque action, quel que soit l'affichage.

| Zone | À quoi elle sert |
|---|---|
| Menu de gauche | Accueil, Réseau, Sauvegardes, Mon compte. Le chiffre rouge à côté d'« Alertes » compte ce qui est à traiter. |
| Bas du menu | À propos, thème clair / sombre (retenu sur l'appareil), votre adresse, déconnexion. |
| Tablette | Le menu se réduit à ses icônes. |
| Téléphone | Une barre en bas : Accueil, Réseau, Alertes, Sauvegardes, Compte. |
| Icône visage | Partout où votre identité intervient : connexion, double validation, comptes. |

![Sur téléphone : barre de navigation en bas.](../captures/21-mobile.png)
*Sur téléphone : barre de navigation en bas.*


## Se connecter

Trois preuves, dans cet ordre : **mot de passe**, **code à usage unique**, puis **visage** pour les administrateurs. Le code vient de votre méthode habituelle (e-mail ou application d'authentification). Comme chez Google, « **Essayer une autre méthode** » propose les autres.

| Méthode | Quand l'utiliser | Bon à savoir |
|---|---|---|
| Code par e-mail | Toujours disponible. | 6 chiffres, 5 minutes, un seul usage, 3 essais. 5 envois par heure au plus. |
| Application d'authentification | Méthode habituelle si vous l'avez configurée. | Google Authenticator, Microsoft Authenticator… Fonctionne sans réseau. |
| Visage, empreinte, PIN de l'appareil ou clé de sécurité (passkey) | Obligatoire pour les administrateurs ; « Me connecter avec mon visage » pour tous. | Le visage ne quitte jamais votre appareil : Vigil reçoit une signature. Impossible à hameçonner. |
| Code de secours | Téléphone perdu. | Ouvre une session limitée qui sert seulement à enregistrer votre nouvel appareil. Vous et l'équipe sécurité êtes prévenus. |

![« Essayer une autre méthode » : e-mail ou code de secours.](../captures/29-autre-methode.png)
*« Essayer une autre méthode » : e-mail ou code de secours.*

> ⚠️ 3 essais ratés (mot de passe, code ou visage) bloquent le compte ET l'adresse IP : 1 minute, puis 15 minutes, 1 heure, 24 heures. Changer d'adresse IP (VPN) ne lève pas le blocage du compte.


## La double validation (code + visage)

Les actions sensibles demandent de prouver à nouveau votre identité, juste avant d'agir : un code (e-mail ou application) PUIS votre visage. La validation ne vaut que pour cette action précise, sur cet objet précis, une seule fois.

| Exemples d'actions | Pourquoi |
|---|---|
| Ajouter, retirer un équipement ; confirmer son empreinte ; importer | Vigil va utiliser ses identifiants sur une nouvelle machine. |
| Changer les plages autorisées, les serveurs DHCP légitimes, créer un profil d'accès | Ce que Vigil a le droit de joindre. |
| Restaurer une configuration, approuver un déploiement | Modifie des équipements en production. |
| Télécharger une configuration | Même masquée, elle décrit votre réseau. |
| Changer des rôles, supprimer un compte | Donne ou retire des pouvoirs. |
| Ajouter ou retirer une méthode de connexion, créer des codes de secours | Sinon, un voleur de mot de passe ajouterait SON téléphone. |

![La double validation, ici pour ajouter un équipement.](../captures/07c-double-validation.png)
*La double validation, ici pour ajouter un équipement.*


## Mon compte

![Mon compte : méthodes de connexion, visages, sessions, historique.](../captures/28-compte-methodes.png)
*Mon compte : méthodes de connexion, visages, sessions, historique.*

- **Méthodes de connexion** : configurez l'application d'authentification (QR code à scanner), choisissez votre méthode habituelle, créez vos 10 codes de secours (montrés une seule fois : notez-les hors du téléphone). Chaque changement vous est signalé par e-mail.
- **Mes visages** : un appareil par ligne ; « Ajouter un appareil » pour un nouveau téléphone ou ordinateur.
- **Sessions ouvertes** : fermez à distance une session oubliée. « **Ce n'était pas moi** » ferme toutes les autres sessions et alerte l'équipe sécurité.
- **Mon historique** : vos connexions et validations, avec l'adresse IP.

![Configurer l'application d'authentification.](../captures/25-totp-qr.png)
*Configurer l'application d'authentification.*


## Qui peut faire quoi

| Action | Consultation | Technicien | Administrateur | Super-admin |
|---|---|---|---|---|
| Voir le réseau, les alertes, les versions | oui | oui | oui | oui |
| Prendre en charge une alerte |  | oui | oui | oui |
| Sauvegarder maintenant, préparer un déploiement |  | oui | oui | oui |
| Configurer le réseau (équipements, plages, profils) |  |  | oui + visage | oui + visage |
| Restaurer, approuver un déploiement, télécharger |  |  | oui + visage | oui + visage |
| Gérer les comptes, lire le journal |  |  | en partie | oui |
| Changer les rôles, supprimer un compte |  |  |  | oui + visage |

Un administrateur dont la session n'a pas été ouverte avec le visage n'a AUCUN pouvoir d'administration, même avec le bon mot de passe.


## Accueil

L'essentiel en un écran : équipements en ligne, ce qui est à traiter (pannes, intrus), configurations sauvegardées et non conformes, état de vos méthodes de connexion. Chaque ligne mène à l'écran détaillé.


## Réseau


### Vue d'ensemble

Relevé toutes les 5 secondes, en direct (le point vert « En direct »). Latence par équipement et courbe des 5 dernières minutes. Un équipement passe « Hors ligne » après 3 relevés manqués (15 s) : alerte, e-mail, et notification Telegram ou Discord si elles sont configurées.


### Équipements

![L'inventaire : filtre, type, site, criticité, état, empreinte SSH.](../captures/07-equipements.png)
*L'inventaire : filtre, type, site, criticité, état, empreinte SSH.*

| N° | Que faire | Ce que vous devez voir |
|---|---|---|
| 1 | « Ajouter un équipement » : nom, adresse de gestion, type, criticité, site et **profil d'accès**. | Aucun mot de passe à taper : les identifiants sont dans le coffre. |
| 2 | « Tester la connexion ». | Ping, SNMPv3 chiffré, SSH par clé : trois coches. |
| 3 | Comparez l'**empreinte SSH** affichée avec celle de l'équipement (`show ip ssh`), cochez « J'ai vérifié ». | Protection contre l'interception : toute autre clé sera ensuite refusée. |
| 4 | « Confirmer (code + visage) ». | L'équipement apparaît, supervisé dans les secondes qui suivent, et sur la carte. |

![Le test de connexion et l'empreinte à confirmer.](../captures/07b-ajout-empreinte.png)
*Le test de connexion et l'empreinte à confirmer.*

- **Fiche équipement** (clic sur une ligne) : courbes de latence et de débit sur 30 minutes, identité lue sur l'équipement, empreinte.
- **Modifier** : nom, site, type, criticité. L'adresse, le profil et l'empreinte ne se modifient pas (retirer puis ajouter).
- **Retirer** : code + visage ; ses sauvegardes sont supprimées.
- **Empreinte « À confirmer »** : bouton « Confirmer » sur la fiche (après un équipement remplacé, par exemple).

![Fiche d'un équipement : latence et débit en direct.](../captures/08-equipement.png)
*Fiche d'un équipement : latence et débit en direct.*


### Topologie

![La carte : vert en ligne, rouge hors ligne, pointillé orange pas encore inscrit.](../captures/09-topologie.png)
*La carte : vert en ligne, rouge hors ligne, pointillé orange pas encore inscrit.*

- La carte est relue toutes les 10 minutes à partir des voisins **LLDP** et **CDP** des équipements inscrits (aucun inconnu n'est contacté).
- « **Relire** » : maintenant. « **Comparer avec…** » : une carte passée ; les liens apparus sont en trait épais, la liste dit ce qui est apparu, a disparu ou a changé de port.
- « **Découvrir le réseau** » (session ouverte avec le visage) : choisissez un équipement de départ et 1 à 3 sauts. Vigil interroge de proche en proche, seulement dans les plages autorisées. Résultat : nouveaux (importables après vérification des empreintes, code + visage), sans adresse, hors plage, injoignables. Un nom ou une description contenant du code est signalé « Texte suspect » et affiché comme du texte.


### Alertes et sonde passive

![Alertes des équipements et détections de la sonde, avec le switch et la prise.](../captures/10-alertes.png)
*Alertes des équipements et détections de la sonde, avec le switch et la prise.*

| Détection | Ce que c'est | Que faire |
|---|---|---|
| Panne | 3 relevés manqués. | « Je m'en occupe » inscrit votre nom ; l'alerte se referme seule au retour. |
| Latence | Plus de 100 ms trois fois de suite. | Vérifier la charge du lien. |
| Boucle probable | Le compteur STP s'emballe. | Chercher un câble branché entre deux prises du même switch. |
| Nouvel appareil | Une adresse MAC jamais vue. | Si attendu : « C'est un appareil connu » (code + visage). Sinon, désactiver la prise indiquée. |
| Usurpation ARP | Un appareil se fait passer pour un équipement inscrit. | Critique : débrancher à la prise indiquée ; activer DAI. |
| DHCP pirate | Un serveur DHCP non déclaré distribue des adresses. | Critique : débrancher (souvent une box) ; activer DHCP snooping. |

> ℹ️ Une usurpation ou un DHCP pirate ne peut jamais être « marqué connu » : il faut agir sur la prise.


### Import CSV et balayage

Pour ajouter beaucoup d'équipements. Chaque ligne est testée, puis vous cochez ceux à importer et confirmez les empreintes (code + visage).

```
nom;ip;type;site;criticite
sw-etage-4;10.99.0.20;switch;Siège · étage 4;normale
routeur-site-b;10.99.0.30;routeur;Site B;critique
```

- Types : switch, routeur, pare-feu, wifi, autre. Criticité : basse, normale, critique. 500 lignes au plus, séparateur « , » ou « ; ».
- Un fichier contenant une colonne de mot de passe, de communauté ou de clé est **refusé entièrement**.
- Les cellules commençant par = + - @ (formules de tableur) sont refusées.
- **Balayage** : une plage de 1 024 adresses au plus (/22), comprise dans une plage autorisée ; ce qui répond au ping sans SNMP est signalé « Sans SNMP ».


### Réglages

- **Plages autorisées** : ce que Vigil a le droit de joindre (un /16 au plus). Toujours refusés : boucle locale, 169.254.0.0/16 (métadonnées cloud), multicast, Vigil lui-même.
- **Serveurs DHCP légitimes** : tout autre est signalé comme pirate.
- **Profils d'accès** : un utilisateur SNMPv3 (SHA-256 + AES-128) et deux clés SSH : lecture (supervision, sauvegarde) et **modification** (restauration, déploiement). Copiez les clés publiques sur vos équipements. Les secrets ne sont jamais réaffichés.


## Sauvegardes


### Versions et comparaison

![Les versions d'un équipement : écarts aux règles, comparaison, historique.](../captures/14-versions.png)
*Les versions d'un équipement : écarts aux règles, comparaison, historique.*

- Sauvegarde automatique (toutes les 60 minutes par défaut) et « Sauvegarder maintenant ». Une nouvelle version n'est créée que si la configuration a changé.
- Les **secrets sont toujours masqués** (`enable secret 9 <masqué:1a2b3c4d>`) ; l'empreinte change si le secret change.
- Une modification faite en dehors de Vigil est marquée « Hors Vigil » et signalée par e-mail.
- **Comparer** : choisissez « Avant » et « Après » : lignes ajoutées en vert, retirées en rouge.
- **Télécharger** : la version masquée, en fichier texte (code + visage).


### Restaurer une version

| N° | Que faire | Ce que vous devez voir |
|---|---|---|
| 1 | « Restaurer » sur une version de l'historique, puis « Restaurer (code + visage) ». | La restauration démarre et se suit étape par étape. |
| 2 | Vigil envoie la configuration avec un **minuteur de retour** sur l'équipement (120 s par défaut). | « appliqué » |
| 3 | Vigil vérifie que l'équipement répond toujours (ping, SSH, SNMP). | « vérification » |
| 4 | Seulement alors, Vigil confirme. | « confirmé » ; une nouvelle version est sauvegardée. |
| 5 | Si la vérification échoue, Vigil ne confirme PAS. | « Non confirmée : retour automatique » : l'équipement revient seul à sa configuration. |


### Conformité

Chaque version est vérifiée contre 10 règles intégrées (SSH v2, pas de Telnet, pas de serveur web non chiffré, mots de passe chiffrés, aucun mot de passe en clair, pas de SNMP v1/v2c, DHCP snooping, inspection ARP, NTP, journaux distants) et vos règles. Une règle intégrée se désactive mais ne se supprime pas.

![Conformité par équipement et par règle.](../captures/15-conformite.png)
*Conformité par équipement et par règle.*


### Déploiements (quatre yeux)

| N° | Que faire | Ce que vous devez voir |
|---|---|---|
| 1 | « Nouveau déploiement » : un nom, les lignes de configuration (« no … » pour retirer), les équipements. | Les commandes dangereuses sont refusées (effacement, redémarrage, comptes, AAA, Telnet, secrets…). |
| 2 | Lisez l'**aperçu** : la différence prévue par équipement et les règles corrigées ou cassées. | C'est une prévision : l'équipement fait foi. |
| 3 | Un **autre administrateur** ouvre le déploiement et « Approuver et lancer (code + visage) ». | L'auteur ne peut jamais approuver son propre déploiement. |
| 4 | Vigil applique au premier équipement (test), puis par lots de 5, avec vérification et confirmation à chaque fois. | Au premier échec : arrêt, l'équipement fautif revient seul, les lots suivants ne sont jamais lancés. |


## Administration

L'espace d'administration a son **adresse dédiée** (par défaut /console-ops), n'est pas référencé et n'est accessible que depuis les réseaux internes.

- **Utilisateurs et rôles** : rôles (code + visage), fermeture des sessions d'un compte, suppression (code + visage).
- **Journal d'audit** : chaque connexion, validation et modification, avec IP et appareil, pour les trois modules. Le bandeau vert confirme que la chaîne d'empreintes est intacte : une ligne modifiée ou effacée en base serait détectée.

![Le journal d'audit et sa vérification d'intégrité.](../captures/24-admin-journal.png)
*Le journal d'audit et sa vérification d'intégrité.*


## Notifications

Les alertes partent par e-mail (adresse RESEAU_NOTIFY_EMAIL_TO dans .env). Telegram (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID) et Discord (DISCORD_WEBHOOK_URL, adresse https://discord.com/api/webhooks/… uniquement) sont facultatifs. Relancez avec `make up` après modification.


## Démonstration : simuler des incidents

| Commande | Ce qui se passe |
|---|---|
| `make lab-panne` / `make lab-repare` | sw-etage-2 s'arrête puis revient : alerte et e-mail, puis fermeture automatique. |
| `make lab-boucle` / `make lab-boucle-fin` | Boucle simulée sur sw-etage-1 : alerte « Boucle probable ». |
| `make lab-intrus` / `make lab-intrus-fin` | Un intrus usurpe routeur-core et joue au serveur DHCP pendant 3 minutes : détecté, localisé (sw-etage-2, Gi1/0/17). |
| `make lab-modif` | sw-etage-1 modifié « à la main » : détecté à la sauvegarde suivante, non conforme. |


## Petit glossaire

| Mot | Sens |
|---|---|
| Passkey | Clé d'accès gardée par votre appareil, débloquée par votre visage, votre empreinte ou votre PIN (norme FIDO2/WebAuthn). |
| Empreinte SSH | Identifiant unique de la clé d'un équipement ; la vérifier empêche qu'un autre se fasse passer pour lui. |
| SNMPv3 | Protocole de supervision ; Vigil n'utilise que sa version authentifiée et chiffrée. |
| LLDP / CDP | Protocoles par lesquels un équipement annonce ses voisins ; Vigil s'en sert pour dessiner la carte. |
| ARP, DHCP | Comment un appareil trouve l'adresse matérielle d'un autre, et obtient son adresse IP ; deux cibles classiques d'attaque. |
| Conformité | Respect des règles de sécurité attendues dans la configuration. |
| Quatre yeux | Une action importante doit être approuvée par une seconde personne. |


## À propos

Vigil est conçu et développé par **OLEKO DIOMBA Glodi-Placide**, dit **« Glody-Claver »**.

Portfolio : [glodyclaver-ui.github.io/glodyclaver.github.io](https://glodyclaver-ui.github.io/glodyclaver.github.io/)

