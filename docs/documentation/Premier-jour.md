# Premier jour

*Installer et lancer Vigil pour la première fois* — Vigil v1.0 · décembre 2026 · par OLEKO DIOMBA Glodi-Placide, dit [« Glody-Claver »](https://glodyclaver-ui.github.io/glodyclaver.github.io/)


## En bref

Ce guide vous emmène de zéro à une plateforme Vigil qui tourne sur votre ordinateur, avec son réseau de démonstration (six équipements virtuels), en une trentaine de minutes la première fois. Aucune connaissance de Python ou de réseau n'est nécessaire : Docker installe et lance tout.

| Étape | Durée | Résultat |
|---|---|---|
| 1. Installer Docker | 10 min | La commande `docker --version` répond |
| 2. Lancer Vigil | 5 à 10 min | 17 services démarrés, l'adresse et le compte de démo s'affichent |
| 3. Faire confiance au certificat | 3 min | Le cadenas du navigateur est normal : le visage peut fonctionner |
| 4. Première connexion | 3 min | Mot de passe, code reçu, visage enregistré |
| 5. Découvrir | 10 min | Le tableau de bord montre le réseau de démonstration en direct |

> ℹ️ Vous voulez seulement voir à quoi ressemble Vigil ? Les captures de ce guide et du manuel montrent le vrai logiciel. Les scénarios de test (docs/preuves) montrent ce qui a été vérifié.


## Ce qu'il vous faut

| Élément | Minimum | Conseillé |
|---|---|---|
| Système | Windows 10/11 (WSL 2), macOS 12+, Linux 64 bits | Windows 11, macOS 14+, Ubuntu 24.04 |
| Mémoire | 8 Go | 16 Go |
| Disque libre | 5 Go | 10 Go |
| Navigateur | Chrome, Edge, Firefox ou Safari récent | Chrome ou Edge (passkeys les plus simples) |
| Pour le « visage » | Windows Hello, Touch ID / Face ID, empreinte Android, ou une clé de sécurité | Un téléphone récent suffit, même avec un PC sans caméra |


## 1. Installer Docker


### Windows 10 et 11

- Téléchargez **Docker Desktop** sur docker.com, lancez l'installateur et gardez l'option **WSL 2** cochée.
- Redémarrez si on vous le demande, puis ouvrez Docker Desktop une fois : l'icône de baleine doit devenir fixe.
- Installez **Git for Windows** (il fournit Git Bash et la commande `make` n'est pas indispensable : voir plus bas).


### macOS

- Téléchargez Docker Desktop (puce Apple ou Intel), glissez-le dans Applications, ouvrez-le une fois.
- Dans un Terminal, `make --version` doit répondre ; sinon : `xcode-select --install`.


### Linux (Ubuntu, Debian)

```
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER     # puis fermez et rouvrez la session
sudo apt install -y make openssl
```

Vérification, quel que soit le système :

```
docker --version
docker compose version
```


## 2. Lancer Vigil (une commande)

Décompressez `vigil-platform.zip`, ouvrez un terminal **dans le dossier** `vigil-platform` (Git Bash sous Windows), puis :

```
make up
```

Sans `make`, les deux commandes équivalentes :

```
sh scripts/init-env.sh
docker compose up -d --build
```

Ce qui se passe :

- Le fichier secret `.env` est créé avec des mots de passe et des clés tirés au hasard (aucun secret n'est écrit dans le code). Il reste sur votre machine : ne le partagez pas, ne le mettez jamais dans Git.
- Docker construit et démarre 17 services : la passerelle HTTPS, les bases de données, Vigil Sécurité, Vigil Réseau, Vigil Sauvegardes, le collecteur, la sonde, la boîte mail de démonstration et six équipements virtuels.
- À la fin, l'écran affiche l'adresse de Vigil et le compte de démonstration :

```
  Vigil           : https://localhost:8443
  Administration  : https://localhost:8443/console-ops
  Boîte mail démo : http://localhost:8025   (codes à 6 chiffres, alertes)
  Compte démo     : admin@vigil-demo.fr
  Mot de passe    : (tiré au hasard, propre à votre installation)
```

> ℹ️ Vous avez fermé le terminal ? `make identifiants` réaffiche l'adresse, le compte et le mot de passe.


## 3. Faire confiance au certificat de Vigil

Vigil ne parle qu'en HTTPS (TLS 1.3 uniquement). Sur votre ordinateur, il fabrique son propre certificat : le navigateur ne le connaît pas et affiche un avertissement. Il faut le lui présenter une fois, **sinon le navigateur refuse la reconnaissance faciale** (les passkeys exigent une connexion de confiance).

```
make certificat        # crée le fichier vigil-ca.crt dans le dossier
```

| Système | Installer vigil-ca.crt |
|---|---|
| Windows | Double-cliquez sur vigil-ca.crt › Installer le certificat › Ordinateur local › « Placer dans le magasin suivant » › **Autorités de certification racines de confiance** › Terminer. Redémarrez le navigateur. |
| macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain vigil-ca.crt` |
| Ubuntu / Debian | `sudo cp vigil-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`  
Chrome sous Linux, en plus : `certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n Vigil -i vigil-ca.crt` |
| Firefox (tous) | Paramètres › Vie privée et sécurité › Certificats › Afficher › Autorités › Importer › cocher « sites web ». |

> ⚠️ Ce certificat est propre à VOTRE installation : sa clé ne quitte jamais votre machine. Après la démonstration, vous pouvez le retirer du magasin de certificats. En production, Vigil utilise un vrai certificat public, obtenu automatiquement.


## 4. Première connexion

| N° | Que faire | Ce que vous devez voir |
|---|---|---|
| 1 | Ouvrez **https://localhost:8443**. | La page « Connexion » de Vigil, sans avertissement de sécurité. |
| 2 | Saisissez l'adresse et le mot de passe affichés par `make up`, puis « Continuer ». | La page « Code de vérification ». |
| 3 | Ouvrez la boîte mail de démonstration **http://localhost:8025** et lisez le dernier message. | Un code à 6 chiffres, valable 5 minutes, utilisable une fois. |
| 4 | Saisissez le code dans Vigil. | La page « Enregistrez votre visage ». |
| 5 | Cliquez « Enregistrer mon visage » et suivez votre appareil (Windows Hello, Touch ID, ou « Utiliser un téléphone » puis scanner le QR code). | « Visage enregistré. Reconnectez-vous » : le compte administrateur doit ouvrir sa session AVEC le visage. |
| 6 | Reconnectez-vous : mot de passe, nouveau code, puis « Vérifier mon visage ». | Le tableau de bord : « Bonjour Administrateur ». |

![Page de connexion (mot de passe, puis code, puis visage).](../captures/01-connexion.png)
*Page de connexion (mot de passe, puis code, puis visage).*

![Première connexion : enregistrement du visage (passkey).](../captures/04-enregistrer-visage.png)
*Première connexion : enregistrement du visage (passkey).*

> ℹ️ Pas de caméra ni de lecteur d'empreinte sur votre PC ? Choisissez « Utiliser un téléphone ou une tablette » : le téléphone fait la reconnaissance faciale et l'ordinateur reçoit seulement une signature. Une clé de sécurité USB (YubiKey) fonctionne aussi.

> ⚠️ 3 essais ratés bloquent le compte et l'adresse quelques minutes (1 min, puis 15 min, 1 h, 24 h). C'est voulu : patientez, ou `make reset up` pour repartir de zéro en démonstration.


## 5. Ce que vous devez voir

![L'accueil : équipements en ligne, ce qui est à traiter, sauvegardes, conformité.](../captures/05-accueil.png)
*L'accueil : équipements en ligne, ce qui est à traiter, sauvegardes, conformité.*

- **Équipements en ligne 4 / 4** : routeur-core, sw-coeur, sw-etage-1, sw-etage-2 sont supervisés toutes les 5 secondes.
- **À traiter** : la sonde signale deux appareils qu'elle voit mais qui ne sont pas inscrits (sw-etage-3 et sw-ancien). C'est normal : vous les ajouterez vous-même (voir le manuel, « Ajouter un équipement » et « Découvrir le réseau »).
- **Configurations sauvegardées** : quelques minutes après le démarrage, les 4 configurations sont sauvegardées ; sw-etage-2 n'est pas conforme (il lui manque la protection contre l'usurpation ARP) : à corriger avec un déploiement (voir le manuel).

![Réseau › Vue d'ensemble, en direct.](../captures/06-reseau.png)
*Réseau › Vue d'ensemble, en direct.*


## 6. Les premiers bons réflexes

| N° | Que faire | Ce que vous devez voir |
|---|---|---|
| 1 | Mon compte › Méthodes de connexion › **Codes de secours** › « Créer mes codes ». Notez-les hors du téléphone. | 10 codes à usage unique : ils vous sauvent si vous perdez votre téléphone. |
| 2 | Mon compte › **Application d'authentification** › « Configurer » ; scannez le QR code avec Google Authenticator ou Microsoft Authenticator. | Votre méthode habituelle devient le code de l'application ; l'e-mail reste disponible par « Essayer une autre méthode ». |
| 3 | Testez une panne : `make lab-panne` puis, au bout de 20 secondes, `make lab-repare`. | Une alerte « sw-etage-2 ne répond plus », un e-mail dans la boîte de démo, puis l'alerte se referme seule. |
| 4 | Testez un intrus : `make lab-intrus`. | « Usurpation ARP : … se fait passer pour routeur-core », localisée sur sw-etage-2, prise Gi1/0/17. |


## Arrêter, relancer, tout effacer

| Commande | Effet |
|---|---|
| `make down` | Arrête Vigil. Les données (comptes, sauvegardes, historique) sont gardées. |
| `make up` | Relance Vigil, avec les mêmes données. |
| `make logs` | Affiche ce que font les services (pour comprendre un problème). |
| `make reset` | Arrête ET efface toutes les données. Le fichier .env est gardé (mêmes mots de passe). |
| Supprimer .env puis `make up` | Tout neuf, avec de nouveaux secrets et un nouveau mot de passe administrateur. |


## Si quelque chose ne va pas

| Ce que vous voyez | Pourquoi | Que faire |
|---|---|---|
| « Cannot connect to the Docker daemon » | Docker n'est pas lancé. | Ouvrez Docker Desktop (ou `sudo systemctl start docker`) et recommencez. |
| « port is already allocated » (8443, 8025) | Un autre logiciel utilise le port. | Dans .env, changez HTTPS_PORT ou MAILPIT_UI_PORT, puis `make up`. |
| Avertissement de certificat | Le certificat local n'est pas installé. | Étape 3 de ce guide, puis redémarrez le navigateur. |
| « Reconnaissance faciale impossible » ou rien ne se passe | Certificat non reconnu, ou adresse différente de localhost. | Installez le certificat ; ouvrez exactement https://localhost:8443. |
| Aucun code reçu | En démonstration, les e-mails ne partent pas sur Internet. | Ouvrez http://localhost:8025. |
| « Trop de codes envoyés » | 5 codes par heure au plus (protection). | Patientez, ou utilisez l'application d'authentification. |
| « Trop de tentatives » | 3 erreurs : blocage temporaire. | Patientez (1 min, puis 15 min…). |
| L'espace d'administration affiche « page introuvable » | Il n'est ouvert qu'aux réseaux internes. | Ouvrez-le depuis l'ordinateur où tourne Vigil. |
| Windows : très lent | WSL 2 manque de mémoire. | Docker Desktop › Settings › Resources : 8 Go au moins. |


## À propos

Vigil est conçu et développé par **OLEKO DIOMBA Glodi-Placide**, dit **« Glody-Claver »**.

Portfolio : [glodyclaver-ui.github.io/glodyclaver.github.io](https://glodyclaver-ui.github.io/glodyclaver.github.io/)

