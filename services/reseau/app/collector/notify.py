"""Notifications d'alerte : e-mail, Telegram, Discord (chacun facultatif).

Seules des destinations fixées dans la configuration sont utilisées, en HTTPS, vers une liste
fermée de domaines : aucune adresse ne vient d'un équipement ou d'une saisie (pas de SSRF).
Le message ne contient jamais d'identifiant ni de configuration.
"""
import logging
from email.message import EmailMessage
from urllib.parse import urlparse

import aiosmtplib
import httpx

log = logging.getLogger("vigil.notify")
DISCORD_HOSTS = {"discord.com", "discordapp.com"}


class Notifier:
    def __init__(self, settings, http: httpx.AsyncClient | None = None, smtp_send=None):
        self.s = settings
        self.http = http or httpx.AsyncClient(timeout=5.0)
        self.smtp_send = smtp_send or aiosmtplib.send
        self.sent: list[dict] = []

    def channels(self) -> list[str]:
        out = []
        if self.s.notify_email_to:
            out.append("email")
        if self.s.telegram_bot_token and self.s.telegram_chat_id:
            out.append("telegram")
        u = urlparse(self.s.discord_webhook_url or "")
        if u.scheme == "https" and u.hostname in DISCORD_HOSTS and u.path.startswith("/api/webhooks/"):
            out.append("discord")
        return out

    async def send(self, title: str, body: str) -> None:
        text = f"{title}\n{body}"[:1500]
        for ch in self.channels():
            try:
                if ch == "email":
                    msg = EmailMessage()
                    msg["From"], msg["To"], msg["Subject"] = self.s.mail_from, self.s.notify_email_to, f"[Vigil Réseau] {title}"[:150]
                    msg.set_content(body + "\n\nOuvrir Vigil Réseau pour le détail. Ce message ne contient aucun lien.")
                    await self.smtp_send(msg, hostname=self.s.smtp_host, port=self.s.smtp_port)
                elif ch == "telegram":
                    await self.http.post(f"https://api.telegram.org/bot{self.s.telegram_bot_token}/sendMessage",
                                         json={"chat_id": self.s.telegram_chat_id, "text": text})
                elif ch == "discord":
                    await self.http.post(self.s.discord_webhook_url, json={"content": text})
                self.sent.append({"channel": ch, "title": title})
            except Exception:       # une notification ratée ne doit jamais arrêter la supervision
                log.warning("Notification %s non envoyée", ch)
