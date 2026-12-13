"""Envoi des e-mails. Règles issues de la revue de sécurité :
- le code n'apparaît JAMAIS dans l'objet (sinon lisible sur l'écran verrouillé) ;
- aucun lien dans les e-mails de sécurité (hameçonnage) ;
- l'appareil, le lieu et l'heure de la demande sont indiqués.
"""
import logging
from email.message import EmailMessage

import aiosmtplib

log = logging.getLogger(__name__)


class Mailer:
    def __init__(self, host: str, port: int, sender: str):
        self.host, self.port, self.sender = host, port, sender
        self.outbox: list[EmailMessage] | None = None  # rempli par les tests au lieu d'envoyer

    async def send(self, to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg.set_content(body)
        if self.outbox is not None:
            self.outbox.append(msg)
            return
        try:
            await aiosmtplib.send(msg, hostname=self.host, port=self.port, timeout=10)
        except (aiosmtplib.SMTPException, OSError):
            log.exception("Envoi d'e-mail impossible")

    async def send_otp(self, to: str, code: str, device: str, ip: str, when: str) -> None:
        await self.send(to, "Ton code de connexion Vigil", (
            f"Ton code de connexion : {code}\n\n"
            "Il expire dans 5 minutes et ne fonctionne qu'une fois.\n\n"
            f"Demande faite depuis : {device}\nAdresse IP : {ip}\nDate : {when}\n\n"
            "Nous ne te demanderons jamais ce code par téléphone, SMS ou message.\n"
            "Ce n'était pas toi ? N'utilise aucun lien : ouvre toi-même l'application Vigil,\n"
            "puis Sécurité > Signaler une connexion.\n"
        ))

    async def send_notice(self, to: str, subject: str, text: str) -> None:
        await self.send(to, subject, text + "\n\nCe n'était pas toi ? Ouvre toi-même l'application Vigil, "
                                            "puis Sécurité > Signaler une connexion.\n")
