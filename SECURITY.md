# Modèle de menaces et parades

Chaque ligne renvoie au code qui applique la parade et au test qui la prouve
(`services/auth/tests/test_security.py`).

| Menace (STRIDE) | Attaque | Parade | Code | Test |
|---|---|---|---|---|
| Usurpation | Mot de passe volé | Le mot de passe seul n'ouvre jamais de session : code e-mail obligatoire, visage en plus pour les admins | `routers/auth.py` | `test_password_alone_never_opens_a_session`, `test_admin_login_requires_code_and_face` |
| Usurpation | Force brute avec changement d'IP (VPN) | Compteur par compte **et** par IP **et** par appareil, blocage après 3 échecs, délais 1 min → 15 min → 1 h → 24 h | `security/ratelimit.py` | `test_lockout_after_3_failures_survives_ip_change_vpn` |
| Usurpation | Fausse IP dans `X-Forwarded-For` | En-tête cru uniquement s'il vient du proxy interne | `deps.py` | `test_spoofed_forwarded_for_from_untrusted_peer_is_ignored` |
| Usurpation | Deviner le code à 6 chiffres | 5 min, usage unique, 3 essais, 5 envois/h, empreinte HMAC liée au défi | `security/otp.py` | `test_otp_is_single_use`, `test_otp_destroyed_after_3_wrong_codes`, `test_otp_expires` |
| Usurpation | Jeton forgé (`alg: none`, HS256) | Algorithme épinglé EdDSA, audience et émetteur vérifiés | `security/tokens.py` | `test_forged_or_unsigned_tokens_rejected` |
| Usurpation | Vol du jeton de rafraîchissement | Cookie `__Host-` HttpOnly Secure SameSite=Strict ; rotation ; réutilisation ⇒ toute la session fermée | `sessions.py` | `test_refresh_rotation_and_stolen_token_reuse`, `test_refresh_cookie_flags` |
| Usurpation | CSRF sur les routes à cookie | SameSite=Strict + contrôle de l'en-tête `Origin` | `deps.require_same_origin` | `test_refresh_refuses_foreign_origin_csrf` |
| Usurpation | Ajouter son propre téléphone avec le seul mot de passe | Ajout d'un facteur = double validation (sauf première passkey à l'inscription) | `routers/webauthn.py` | `test_adding_a_passkey_later_requires_stepup` |
| Altération | Maquiller le journal | Chaîne HMAC + droits retirés + déclencheur PostgreSQL | `security/audit.py`, `migrate.py` | `test_audit_chain_detects_tampering` |
| Répudiation | « Ce n'était pas moi » | Chaque connexion journalisée : IP, appareil, horodatage, facteurs | `routers/auth.py` | `test_every_login_is_audited_with_ip_device_time` |
| Fuite | Savoir si un compte existe | Même réponse et même temps de calcul pour un compte inconnu | `security/passwords.py` | `test_unknown_email_and_wrong_password_get_the_same_answer`, `test_register_does_not_reveal_existing_accounts` |
| Fuite | Code lisible sur l'écran verrouillé, lien de hameçonnage | Aucun code dans l'objet, aucun lien dans les e-mails | `mail.py` | `test_otp_email_has_no_code_in_subject_and_no_links` |
| Fuite | Mots de passe en clair | Argon2id (64 Mio, 3 passes), jamais MD5/SHA-1 | `security/passwords.py` | `test_passwords_are_argon2id_never_plaintext` |
| Déni de service | Verrouiller exprès un compte | Blocages temporaires seulement, mode renforcé en cas d'attaque répartie | `security/ratelimit.py` | `test_lockout_applies_to_unknown_accounts_too` |
| Élévation | Appeler l'API admin sans droit | Permissions relues en base à chaque requête | `deps.require_permission` | `test_rbac_is_enforced_server_side` |
| Usurpation | Rejouer un code d'application (TOTP) vu par-dessus l'épaule | RFC 6238, ±30 s, intervalle déjà utilisé refusé ; secret chiffré AES-GCM lié au compte | `security/methods.py` | `test_totp_rfc6238_vectors_and_replay`, `test_enable_totp_needs_strong_proof_then_login_with_app` |
| Usurpation | Ajouter SON application d'authentification avec le seul mot de passe | Activation, retrait et codes de secours exigent la double validation | `routers/account.py` | `test_enable_totp_needs_strong_proof_then_login_with_app` |
| Usurpation | Abuser d'un code de secours | Usage unique (mise à jour atomique), empreinte HMAC, jamais sans mot de passe, session sans pouvoir d'administration ni double validation, e-mail d'alerte | `routers/auth.py` | `test_recovery_codes_single_use_limited_session`, `test_recovery_never_alone_and_unavailable_methods_refused` |
| Élévation | Action critique avec une session volée | Jeton de double validation (code + visage) lié à l'action et à la cible, usage unique | `deps.require_permission` | `test_critical_action_needs_stepup_bound_to_action_and_target`, `test_stepup_code_alone_is_not_enough` |

## Autres mesures

- **Transport** : TLS 1.3 uniquement, HSTS (2 ans, preload), CSP stricte, `X-Frame-Options: DENY` (Caddy + API).
- **Injections SQL** : uniquement l'ORM SQLAlchemy et des paramètres liés, aucun SQL concaténé.
- **XSS** : l'API ne renvoie que du JSON avec `Content-Security-Policy: default-src 'none'`.
- **Secrets** : uniquement dans `.env`, généré au premier lancement (`scripts/init-env.sh`), ignoré par git ; `gitleaks` en CI.
- **Conteneurs** : utilisateur non-root, système de fichiers en lecture seule, `no-new-privileges`, aucune capacité Linux.
- **Réseaux** : seul Caddy publie un port ; bases de données sur un réseau interne sans Internet.
- **Base de données** : rôle de migration et rôle applicatif séparés ; l'API ne peut pas modifier la structure.

## Signaler une vulnérabilité

Ouvrir une issue privée (GitHub Security Advisories), sans détail public avant correction.
