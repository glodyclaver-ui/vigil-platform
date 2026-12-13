"""Rôles et permissions de toute la plateforme (Sécurité, Réseau, Sauvegardes).

Les permissions sont relues en base à CHAQUE requête : retirer un rôle prend effet
immédiatement, sans attendre l'expiration du jeton. Le front-end ne décide jamais.
"""

PERMISSIONS = {
    # Sécurité
    "users:read", "users:write", "users:delete", "roles:write", "sessions:revoke", "audit:read", "policy:write",
    # Réseau
    "net:read", "net:alerts:ack", "net:config",
    # Sauvegardes
    "bak:read", "bak:run", "bak:approve", "bak:restore", "bak:download",
}

# Actions critiques : exigent en plus un jeton de double validation (code + visage) lié à l'action.
CRITICAL = {"users:delete", "roles:write", "policy:write", "bak:restore", "bak:download", "net:config"}

DEFAULT_ROLES: dict[str, tuple[str, set[str]]] = {
    "lecteur": ("Consultation", {"net:read", "bak:read"}),
    "technicien": ("Technicien réseau", {"net:read", "net:alerts:ack", "bak:read", "bak:run"}),
    "admin": ("Administrateur", {"users:read", "users:write", "sessions:revoke", "audit:read",
                                 "net:read", "net:alerts:ack", "net:config", "bak:read", "bak:run", "bak:approve",
                                 "bak:restore", "bak:download"}),
    "superadmin": ("Super-administrateur", set(PERMISSIONS)),
}

# Rôles dont la connexion exige code ET passkey (visage), quel que soit le premier facteur.
STRONG_AUTH_ROLES = {"admin", "superadmin"}
