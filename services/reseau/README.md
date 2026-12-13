# Vigil Réseau

Supervision en temps réel, inventaire des équipements, alertes, notifications et
découverte de la topologie par LLDP. Lecture seule : Vigil ne modifie jamais un équipement.

## Ce qui tourne

| Conteneur | Rôle | Réseaux |
|---|---|---|
| `reseau` | API (FastAPI). Vérifie chaque jeton, chaque droit, chaque double validation. N'ouvre **aucune** connexion vers un équipement. | `app`, `data` |
| `collecteur` | Seul composant qui parle aux équipements : ping, SNMPv3, SSH. Seul détenteur de la clé privée du coffre. | `data`, `lab`, `egress` |
| `sonde` | Sonde passive : lit les en-têtes ARP et DHCP (nouvel appareil, usurpation ARP, DHCP pirate). Ni base, ni identifiants ; seule capacité NET_RAW. | `lab`, `data` |
| `reseau-migrate` | Crée les tables, protège le journal, prépare le labo de démonstration, puis s'arrête. | `data` |
| `lab-*` (×6) | Équipements virtuels du labo (SNMPv3, SSH par clé, voisins LLDP et CDP, table MAC, STP, trafic). `lab-intrus` : attaque simulée, à la demande. | `lab` (interne) |

## Démonstration

```bash
make up                 # toute la plateforme, labo compris
python scripts/e2e_reseau.py   # parcours complet, 17 étapes vérifiées (voir docs/preuves/)
make lab-panne          # arrête sw-etage-2 : alerte en ~15 s, e-mail dans Mailpit (http://localhost:8025)
make lab-repare         # le redémarre : l'alerte se referme seule
make lab-boucle         # boucle simulée sur sw-etage-1 : alerte « boucle probable » (make lab-boucle-fin)
make lab-intrus         # intrus : usurpation ARP de routeur-core + faux DHCP, localisé sur sw-etage-2 prise Gi1/0/17
```

Au démarrage, quatre équipements sont déjà inscrits (routeur-core, sw-coeur, sw-etage-1, sw-etage-2).
Le cinquième, **sw-etage-3**, ne l'est pas : la découverte depuis sw-coeur le trouve, et derrière lui
**sw-ancien**, un vieux Cisco qui ne parle que CDP. Elle signale
aussi **ap-hall** (annoncé sans adresse, avec un texte piégé `<img onerror>` dans sa description)
et **sw-labo** (adresse 172.16.5.2, hors des plages autorisées : jamais interrogé).

## API

Toutes les routes exigent un jeton de Vigil Sécurité. Les droits sont relus auprès de Vigil Sécurité
à chaque requête : un rôle retiré ou une session fermée s'appliquent immédiatement.

| Méthode | Route | Droit | En plus |
|---|---|---|---|
| GET | `/reseau/overview` | `net:read` | |
| GET | `/reseau/devices` · `/reseau/devices/{id}` | `net:read` | |
| GET | `/reseau/devices/{id}/metrics?points=120` | `net:read` | latence, débit entrant/sortant |
| GET | `/reseau/alerts?open_only=true` | `net:read` | |
| POST | `/reseau/alerts/{id}/ack` | `net:alerts:ack` | nom inscrit au journal |
| WS | `/reseau/live` | `net:read` | jeton dans le **premier message** (jamais dans l'URL), origine vérifiée |
| GET | `/reseau/topology?snapshot=` | `net:read` | équipements + liens (état des liens), dernière carte ou carte passée |
| GET | `/reseau/topology/snapshots` · `/reseau/topology/diff?since=&until=` | `net:read` | cartes relues toutes les 10 min ; apparus, disparus, liens ajoutés, retirés ou déplacés |
| POST | `/reseau/topology/refresh` | `net:config` | relire la carte maintenant (aucun inconnu contacté) |
| POST | `/reseau/imports/csv` | `net:config` | colonnes nom, ip, type, site, criticite ; colonne de secret = fichier refusé ; formules refusées |
| POST | `/reseau/sweeps` | `net:config` | session ouverte avec le visage ; plage /22 au plus, dans une plage autorisée |
| GET · POST | `/reseau/batches/{id}` · `/reseau/batches/{id}/confirm` | `net:read` · `net:config` | testés avec succès + empreintes confirmées + code + visage (cible `batch:{id}`) |
| PATCH | `/reseau/devices/{id}` | `net:config` | nom, site, type, criticité seulement |
| GET | `/reseau/detections?state=open` | `net:read` | nouvel appareil, usurpation ARP, DHCP pirate, avec switch et prise |
| POST | `/reseau/detections/{id}/ack` · `/known` | `net:alerts:ack` · `net:config` | « connu » : nouveaux appareils seulement, code + visage |
| GET · PUT | `/reseau/settings/dhcp` | `net:read` · `net:config` | serveurs DHCP légitimes ; PUT : code + visage |
| GET · PUT | `/reseau/settings/ranges` | `net:config` | PUT : code + visage (cible `ranges`) |
| GET · POST | `/reseau/profiles` | `net:config` | POST : code + visage ; secrets chiffrés pour le collecteur |
| POST | `/reseau/devices/test` | `net:config` | adresse dans les plages ; renvoie l'empreinte SSH |
| POST | `/reseau/devices` | `net:config` | test réussi < 10 min, empreinte confirmée identique, code + visage (cible = adresse) |
| DELETE | `/reseau/devices/{id}` | `net:config` | code + visage (cible = id) |
| POST | `/reseau/discoveries` | `net:config` | session ouverte avec le visage ; profondeur 1 à 3 ; une seule à la fois |
| GET · DELETE | `/reseau/discoveries/{id}` | `net:read` · `net:config` | suivi · annulation |
| POST | `/reseau/discoveries/{id}/import` | `net:config` | nouveaux équipements seulement, empreintes confirmées, code + visage (cible `discovery:{id}`) |

Les comptes admin et super-admin doivent avoir ouvert leur session avec la reconnaissance faciale,
sinon toute route répond 403 avec `X-Passkey-Required: 1`.

## Sécurité, en une page

- **Coffre** : identifiants SNMPv3 et clé SSH chiffrés (X25519 + HKDF-SHA256 + AES-256-GCM, la ligne de
  base sert de donnée associée : un secret recopié vers un autre profil ne se déchiffre pas). L'API ne
  détient que la clé publique : elle chiffre, elle ne sait pas déchiffrer.
- **SSRF** : chaque adresse est vérifiée avant toute connexion (plages autorisées, et toujours interdits :
  boucle locale, lien local et métadonnées cloud, multicast, adresses du collecteur). Une plage plus large
  qu'un /16 est refusée.
- **SNMPv3 authPriv uniquement** (SHA-256 / AES-128). Aucune communauté v1/v2c.
- **SSH** : clé uniquement ; empreinte de l'équipement relevée avant toute authentification, confirmée par
  un humain, puis **épinglée** : une autre clé = connexion refusée (protection contre l'intercepteur).
- **Données des équipements = données non fiables** : noms et descriptions nettoyés (caractères de contrôle,
  bidirectionnels, invisibles) et marqués « suspects » s'ils contiennent du code.
- **Découverte bornée** : profondeur ≤ 3, ≤ 200 équipements, 4 en parallèle, dédoublonnage par châssis,
  annulable ; rien n'est ajouté sans validation humaine.
- **Base** : rôle `reseau_runtime` limité au schéma `reseau` (ne voit pas les comptes de Vigil Sécurité) ;
  journal d'audit chaîné par HMAC, en ajout seul (droits retirés + déclencheur).
- **Conteneurs** : utilisateur non-root, système de fichiers en lecture seule, aucune capacité Linux
  (le ping utilise les sockets ICMP non privilégiés).

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q        # 44 tests (contrôle d'accès, double validation, coffre, SSRF, LLDP, alertes, découverte)
bandit -q -r app           # analyse statique
pip-audit -r requirements.txt
```

## Limites assumées

- **Sonde** : dans le labo, elle voit les diffusions (ARP, DHCP) ; en production, branchez son interface
  sur un port miroir pour tout voir. Elle connaît la vraie MAC des équipements inscrits en les interrogeant
  par ARP une fois par minute. Un équipement remplacé (nouvelle MAC) sera signalé comme usurpation : c'est voulu.
- **Boucles** : détectées par l'emballement du compteur STP (3 changements de topologie ou plus par relevé).
- **Carte** : la relecture planifiée ne contacte que les équipements inscrits ; seule une découverte lancée
  par un humain (avec le visage) interroge des inconnus.
