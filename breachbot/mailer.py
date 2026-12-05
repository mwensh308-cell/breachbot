"""إرسال كود التحقق على الإيميل عن طريق SMTP.

بيشتغل مع أي مزود SMTP: Brevo (خطة مجانية)، Resend، Gmail (App Password)،
أو سيرفر إيميل خاص.
"""
from __future__ import annotations

import asyncio
import smtplib
import ssl
from email.message import EmailMessage
from typing import Optional


class MailError(RuntimeError):
    """الإرسال فشل."""


class SmtpMailer:
    def __init__(
        self,
        host: str,
        port: int,
        sender: str,
        *,
        username: Optional[str] = None,
        password: Optional[str] = None,
        security: str = "starttls",
        timeout: float = 25.0,
    ) -> None:
        self.host = host
        self.port = port
        self.sender = sender
        self.username = username
        self.password = password
        self.security = security
        self.timeout = timeout

    async def send(self, to_email: str, subject: str, body: str) -> None:
        await asyncio.to_thread(self._send_sync, to_email, subject, body)

    def _send_sync(self, to_email: str, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to_email
        message["Subject"] = subject
        message.set_content(body)

        try:
            if self.security == "ssl":
                context = ssl.create_default_context()
                with smtplib.SMTP_SSL(
                    self.host, self.port, timeout=self.timeout, context=context
                ) as server:
                    self._login_and_send(server, message)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as server:
                    if self.security == "starttls":
                        server.starttls(context=ssl.create_default_context())
                    self._login_and_send(server, message)
        except (smtplib.SMTPException, OSError) as exc:
            raise MailError(str(exc)) from exc

    def _login_and_send(self, server: smtplib.SMTP, message: EmailMessage) -> None:
        if self.username and self.password:
            server.login(self.username, self.password)
        server.send_message(message)
