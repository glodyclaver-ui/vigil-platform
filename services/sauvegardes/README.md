# Vigil Sauvegardes

Sauvegarde automatique des configurations, versions et comparaison, conformité, restauration et
déploiement de masse. Le code vit dans `services/reseau` (même image, **inventaire commun**) :

| Conteneur | Rôle |
|---|---|
| `sauvegardes` | API `/sauvegardes/*` (`app/backup_main.py`, `app/routers/sauvegardes.py`). Ne touche aucun équipement ; n'a que la clé **publique** du coffre : il ne lit jamais une configuration en clair. |
| `collecteur` | Exécute sauvegardes, restaurations et déploiements (`app/collector/backup.py`). |

## Ce qui protège quoi

- **Deux comptes par équipement** : lecture (`vigil-backup`, sauvegarde) et modification (`vigil-admin`, clé
  distincte rangée à part dans le coffre, utilisée seulement pour une restauration ou un déploiement validé).
- **Secrets jamais visibles** : la configuration complète est scellée pour le collecteur ; l'API, l'écran et le
  téléchargement n'ont que la version masquée (`enable secret 9 <masqué:1a2b3c4d>`). L'empreinte (HMAC) montre
  qu'un secret a changé sans permettre de le retrouver.
- **Modification provisoire** : chaque changement part avec un minuteur côté équipement (`revert-timer`). Vigil
  vérifie ensuite l'équipement (ping, SSH, SNMP) et ne confirme qu'après. Sinon, l'équipement revient seul.
- **Déploiement** : lignes interdites refusées (effacement, redémarrage, comptes, AAA, Telnet, communauté SNMP,
  mot de passe en clair, commandes arbitraires) ; aperçu calculé (prévision) avec les règles corrigées ou cassées ;
  **approbation par un second administrateur** (jamais l'auteur) avec code + visage ; équipement test, puis lots de 5,
  arrêt à la première erreur.
- **Conformité** : 10 règles intégrées (SSH v2, Telnet, HTTP, chiffrement, mot de passe en clair, SNMP v1/v2c,
  DHCP snooping, DAI, NTP, syslog) + règles personnelles (motifs bornés, sans quantificateurs imbriqués : pas de ReDoS).
- **Changement hors de Vigil** : détecté à la sauvegarde suivante, comparaison prête, e-mail.

## API

| Méthode | Route | Droit | En plus |
|---|---|---|---|
| GET | `/sauvegardes/overview` · `/devices` · `/devices/{id}/versions` | `bak:read` | |
| GET | `/sauvegardes/versions/{id}` · `/diff?a=&b=` | `bak:read` | version masquée, différence unifiée |
| GET | `/sauvegardes/versions/{id}/download` | `bak:download` | code + visage (cible `version:{id}`), version masquée |
| POST | `/sauvegardes/run` | `bak:run` | maintenant (liste vide = tous) |
| GET | `/sauvegardes/compliance` | `bak:read` | par équipement et par règle |
| POST · PATCH · DELETE | `/sauvegardes/rules` | `bak:approve` | règle intégrée : désactivable, pas supprimable |
| GET · PUT | `/sauvegardes/settings` | `bak:read` · `bak:approve` | fréquence (15 min à 24 h), minuteur (60 à 900 s) |
| POST · GET | `/sauvegardes/restores` | `bak:restore` | code + visage (cible `restore:{équipement}:{version}`) |
| POST · GET | `/sauvegardes/deployments` | `bak:run` | aperçu, en attente d'approbation |
| POST | `/sauvegardes/deployments/{id}/approve` · `/reject` · `/cancel` | `bak:approve` (+ `bak:restore`) | un autre administrateur, code + visage (cible `deploy:{id}`) |

## Démonstration

```bash
python scripts/e2e_sauvegardes.py   # 10 étapes avec deux administrateurs (voir docs/preuves/)
make lab-modif                      # change sw-etage-1 « à la main » : détecté à la sauvegarde suivante
```
