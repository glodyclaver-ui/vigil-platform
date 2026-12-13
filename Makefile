.PHONY: up certificat identifiants down logs reset test lint audit lab-panne lab-repare lab-boucle lab-boucle-fin lab-intrus lab-intrus-fin lab-modif

up: .env
	docker compose up -d --build
	@echo ""
	@echo "  Vigil           : https://localhost:$$(grep ^HTTPS_PORT .env | cut -d= -f2)"
	@echo "  Administration  : https://localhost:$$(grep ^HTTPS_PORT .env | cut -d= -f2)$$(grep ^ADMIN_PATH .env | cut -d= -f2)"
	@echo "  Boîte mail démo : http://localhost:$$(grep ^MAILPIT_UI_PORT .env | cut -d= -f2)   (codes à 6 chiffres, alertes)"
	@echo "  Compte démo     : $$(grep ^SEED_ADMIN_EMAIL .env | cut -d= -f2)"
	@echo "  Mot de passe    : $$(grep ^SEED_ADMIN_PASSWORD .env | cut -d= -f2)"
	@echo ""
	@echo "  Guide : docs/documentation/Premier-jour.pdf"

certificat:   ## copie le certificat racine local de Vigil (à installer pour utiliser le visage dans le navigateur)
	docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./vigil-ca.crt
	@echo "Certificat enregistré : vigil-ca.crt (voir docs/documentation/Premier-jour.pdf, étape « Faire confiance à Vigil »)"

identifiants:   ## réaffiche l'adresse et le compte de démonstration
	@echo "Vigil : https://localhost:$$(grep ^HTTPS_PORT .env | cut -d= -f2) · $$(grep ^SEED_ADMIN_EMAIL .env | cut -d= -f2) · $$(grep ^SEED_ADMIN_PASSWORD .env | cut -d= -f2)"

.env:
	@sh scripts/init-env.sh

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

reset:
	docker compose down -v

SERVICES = auth reseau

test:
	@for s in $(SERVICES); do echo "== $$s"; (cd services/$$s && python -m pytest -q) || exit 1; done

lint:
	@for s in $(SERVICES); do (cd services/$$s && bandit -q -r app) || exit 1; done

audit:
	@for s in $(SERVICES); do (cd services/$$s && pip-audit -r requirements.txt) || exit 1; done

lab-panne:   ## simule une panne : arrête sw-etage-2 (alerte en 15 s, e-mail dans Mailpit)
	docker compose stop lab-sw-etage-2

lab-repare:
	docker compose start lab-sw-etage-2

lab-boucle:  ## simule une boucle sur sw-etage-1 (alerte « boucle probable »)
	docker compose exec lab-sw-etage-1 touch /tmp/lab-boucle

lab-boucle-fin:
	docker compose exec lab-sw-etage-1 rm -f /tmp/lab-boucle

lab-modif:   ## modifie sw-etage-1 « à la main » (serveur HTTP réactivé) : détecté à la sauvegarde suivante
	docker compose exec lab-sw-etage-1 sed -i 's/^no ip http server$$/ip http server/' /etc/lab/running-config

lab-intrus:  ## lance un intrus : usurpation ARP de routeur-core + faux serveur DHCP (3 minutes)
	docker compose --profile intrusion up -d lab-intrus

lab-intrus-fin:
	docker compose --profile intrusion rm -sf lab-intrus
