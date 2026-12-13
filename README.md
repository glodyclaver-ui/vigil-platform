# Vigil — plateforme de sécurité et d'administration réseau

Une plateforme, trois modules, une seule connexion, une seule commande pour tout lancer.

| Module | Rôle | État |
|---|---|---|
| **Vigil Sécurité** (`services/auth`) | Mot de passe Argon2id + code à usage unique (e-mail ou application) + reconnaissance faciale (passkey), « Essayer une autre méthode », codes de secours, rôles, journal inaltérable | ✅ |
| **Vigil Réseau** (`services/reseau`) | Supervision temps réel (SNMPv3, ping), alertes (e-mail, Telegram, Discord), inventaire, import CSV, balayage, carte LLDP/CDP comparée, sonde passive (ARP, DHCP), boucles | ✅ |
| **Vigil Sauvegardes** (`services/sauvegardes`) | Sauvegardes automatiques, versions masquées, comparaison, conformité, restauration avec retour automatique, déploiement à quatre yeux | ✅ |
| **Interface web** (`infra/web`) | Tous les écrans, ordinateur, tablette et téléphone, sombre et clair ; JavaScript sans framework, CSP stricte | ✅ |

## 📘 Documentation

| Document | Pour qui | PDF | En ligne |
|---|---|---|---|
| **Premier jour** | Installer et lancer Vigil la première fois, pas à pas | [PDF](docs/documentation/Premier-jour.pdf) | [lire](docs/documentation/Premier-jour.md) |
| **Manuel d'utilisation** | Chaque écran, chaque action | [PDF](docs/documentation/Manuel-d-utilisation.pdf) | [lire](docs/documentation/Manuel-d-utilisation.md) |
| **Présentation du projet** | Objectifs, architecture, sécurité, choix techniques, qualité | [PDF](docs/documentation/Presentation-du-projet.pdf) | [lire](docs/documentation/Presentation-du-projet.md) |

Aussi : [décisions d'architecture](docs/DECISIONS.md) · [sécurité, menace par menace](SECURITY.md) · [captures de l'interface](docs/captures/) ·
[traces des essais](docs/preuves/) · [maquettes](docs/maquettes/).

![Accueil de Vigil](docs/captures/05-accueil.png)

## Lancer la démo (une commande)

Prérequis : Docker (et `make`, `openssl`). Le guide [Premier jour](docs/documentation/Premier-jour.pdf) détaille chaque système.

```bash
make up            # crée .env (secrets aléatoires), construit et démarre les 17 services
make certificat    # puis installer vigil-ca.crt : indispensable pour le visage dans le navigateur
```

Ou, sans `make` : `sh scripts/init-env.sh && docker compose up -d --build`.

| Quoi | Où |
|---|---|
| Vigil | `https://localhost:8443` |
| Administration (réseaux internes seulement) | `https://localhost:8443/console-ops` |
| Boîte mail de démonstration (codes, alertes) | `http://localhost:8025` |
| Compte de démonstration | affiché par `make up` (`make identifiants` pour le revoir) |

Aucun secret n'est écrit dans le code : `init-env.sh` génère `.env` (clés de signature, coffre X25519, mots de passe des
bases, clés HMAC, mot de passe administrateur).

### Vérifier soi-même (sur une plateforme neuve : `make reset up`)

```bash
make test                                        # 87 tests (Sécurité, Réseau, Sauvegardes)
python scripts/e2e_reseau.py                     # 17 étapes
python scripts/e2e_sauvegardes.py                # 10 étapes, deux administrateurs
python scripts/e2e_interface.py . docs/captures  # l'interface dans Chromium, visage simulé (33 écrans)
```

Simuler des incidents : `make lab-panne`, `make lab-boucle`, `make lab-intrus`, `make lab-modif`.

## Architecture

```
Navigateur ──HTTPS (443)──► Caddy ──► Vigil Auth ──► PostgreSQL (rôles séparés, journal en ajout seul)
             TLS 1.3, HSTS,    │                └──► Redis (limites, codes, parcours de connexion)
             CSP, filtrage IP  ├──► Vigil Réseau (API) ──► PostgreSQL (schéma « reseau ») + Redis
                               ├──► Vigil Sauvegardes (API) ──► même base, inventaire commun
                               └──► Interface web (fichiers statiques)
                                        │ tâches (Redis)
                                        ▼
                         Collecteur ──SNMPv3 / SSH / ping──► équipements (réseau « lab » interne)
```

- Réseau `lab` : interne, seuls le collecteur et les équipements virtuels y sont ; l'API Réseau n'y a pas accès.

- Réseau `edge` : seul Caddy publie un port.
- Réseaux `app` et `data` : internes, les bases n'ont pas accès à Internet.
- Les autres modules vérifient les jetons avec la clé publique (`/.well-known/jwks.json`).

## Parcours de connexion

| Profil | Étapes |
|---|---|
| Utilisateur | mot de passe → code (e-mail 6 chiffres 5 min, ou application d'authentification) |
| Admin | mot de passe → code → reconnaissance faciale (passkey) |
| Passkey d'abord | visage → (code si admin) |
| « Essayer une autre méthode » | e-mail, application d'authentification, ou code de secours |
| Code de secours | mot de passe → code de secours : session limitée (aucun pouvoir d'administration), pour enregistrer un nouvel appareil |
| Action critique | code (e-mail ou application) + visage, liés à l'action et à sa cible, valables 5 min, une seule fois |

## Sécurité

Voir **[SECURITY.md](SECURITY.md)** : chaque menace, sa parade, le code et le test qui la prouve.

```bash
make test    # 87 tests de sécurité
make lint    # bandit
make audit   # pip-audit
```

## API Vigil Auth

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/auth/register` | Inscription (même réponse si l'adresse existe déjà) |
| POST | `/auth/login` | Mot de passe → ouvre un parcours |
| POST | `/auth/otp/verify` | Code (e-mail ou application) |
| POST | `/auth/flow/method` | « Essayer une autre méthode » : email, totp, recovery |
| POST | `/auth/recovery/verify` | Code de secours (session limitée) |
| POST · DELETE | `/auth/account/totp/setup` · `/enable` · `/auth/account/totp` | Application d'authentification (preuve forte exigée) |
| POST · PUT | `/auth/account/recovery-codes` · `/auth/account/preferred` | Codes de secours · méthode habituelle |
| POST | `/auth/webauthn/login/options` · `/verify` | Connexion par passkey |
| POST | `/auth/webauthn/flow/options` · `/verify` | Étape « visage » d'un parcours |
| POST | `/auth/webauthn/register/options` · `/verify` | Ajouter une passkey |
| POST | `/auth/stepup/start` · `/verify` | Double validation d'une action critique |
| POST | `/auth/refresh` · `/auth/logout` | Session (cookie HttpOnly) |
| GET | `/auth/me`, `/auth/account/sessions`, `/auth/account/history` | Mon compte |
| POST | `/auth/account/report` | « Ce n'était pas moi » |
| GET/DELETE/PUT | `/auth/admin/users…` | Administration (permissions + double validation) |
| GET | `/auth/admin/audit`, `/auth/admin/audit/verify` | Journal et contrôle d'intégrité |
| GET | `/.well-known/jwks.json` | Clé publique des jetons |

## À propos

**Vigil** est conçu et développé par **OLEKO DIOMBA Glodi-Placide**, dit **« Glody-Claver »** : conception, architecture, sécurité, développement, tests et documentation.
Site et portfolio : <https://glodyclaver-ui.github.io/glodyclaver.github.io/>

Les règles de sécurité de la plateforme sont décrites dans [`docs/DECISIONS.md`](docs/DECISIONS.md).
