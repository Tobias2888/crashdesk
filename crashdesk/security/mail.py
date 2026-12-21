"""Sending e-mail over SMTP with STARTTLS. Without SMTP_HOST the mails are only written to the log (development)."""

import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from crashdesk.config import Settings

log = logging.getLogger("crashdesk.mail")


@dataclass(frozen=True)
class Mail:
    to: str
    subject: str
    text: str


class Mailer:
    def __init__(self, settings: Settings):
        self.settings = settings

    @property
    def is_configured(self) -> bool:
        return bool(self.settings.smtp_host and self.settings.smtp_from)

    def send(self, mail: Mail) -> bool:
        if not self.is_configured:
            log.warning("SMTP is not set up; mail to %s not sent: %s", mail.to, mail.subject)
            return False
        message = EmailMessage()
        message["From"] = self.settings.smtp_from
        message["To"] = mail.to
        message["Subject"] = mail.subject
        message["Date"] = formatdate(localtime=False)
        message["Message-ID"] = make_msgid(domain=self.settings.smtp_from.rsplit("@", 1)[-1])
        message["Auto-Submitted"] = "auto-generated"
        message.set_content(mail.text)
        try:
            with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port, timeout=20) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                if self.settings.smtp_user:
                    smtp.login(self.settings.smtp_user, self.settings.smtp_password)
                smtp.send_message(message)
            return True
        except (OSError, smtplib.SMTPException) as error:
            log.error("Mail to %s could not be sent: %s", mail.to, error)
            return False


class MemoryMailer(Mailer):
    """Keeps the mails instead of sending them (tests)."""

    def __init__(self, settings: Settings):
        super().__init__(settings)
        self.outbox: list[Mail] = []

    @property
    def is_configured(self) -> bool:
        return True

    def send(self, mail: Mail) -> bool:
        self.outbox.append(mail)
        return True
