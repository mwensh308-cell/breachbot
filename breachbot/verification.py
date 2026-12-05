"""منطق التحقق من ملكية الإيميل، منفصل عن تليجرام عشان يتست بسهولة."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .mailer import MailError, SmtpMailer
from .store import Store, new_code


@dataclass
class CodeRequestResult:
    status: str  # sent | rate_limited | mail_failed | mail_disabled
    email: str = ""
    retry_in_minutes: int = 0
    code_id: int = 0


@dataclass
class CodeCheckResult:
    status: str  # ok | wrong | locked | expired | missing
    email: str = ""
    attempts_left: int = 0


EMAIL_SUBJECT = "كود التحقق: {code}"

EMAIL_BODY = """كود التحقق بتاعك: {code}

الكود صالح {minutes} دقيقة، ومحتاجينه عشان نوريك نتيجة فحص الإيميل.

لو مطلبتش الكود ده، تجاهل الرسالة. حد عنده الإيميل ده بيحاول يفحصه على بوت
"حكايات لأ"، والكود ده مابيعملش حاجة لو محدش استخدمه.

بوت حكايات لأ
"""


class VerificationService:
    def __init__(
        self,
        store: Store,
        mailer: Optional[SmtpMailer],
        *,
        code_ttl_minutes: int = 15,
        max_attempts: int = 5,
        codes_per_hour: int = 3,
        verified_minutes: int = 30,
    ) -> None:
        self.store = store
        self.mailer = mailer
        self.code_ttl_minutes = code_ttl_minutes
        self.max_attempts = max_attempts
        self.codes_per_hour = codes_per_hour
        self.verified_minutes = verified_minutes

    async def request_code(
        self, chat_id: int, email: str, now: Optional[int] = None
    ) -> CodeRequestResult:
        now = int(time.time()) if now is None else now

        if self.mailer is None:
            return CodeRequestResult(status="mail_disabled", email=email)

        sent_count = self.store.count_events(chat_id, "code", 3600, now)
        if sent_count >= self.codes_per_hour:
            oldest = self.store.oldest_event(chat_id, "code", 3600, now)
            retry = 60 if oldest is None else max(1, 60 - (now - oldest) // 60)
            return CodeRequestResult(
                status="rate_limited", email=email, retry_in_minutes=int(retry)
            )

        code = new_code()
        code_id = self.store.create_code(
            chat_id, email, code, self.code_ttl_minutes * 60, now
        )
        self.store.add_event(chat_id, "code", now)

        try:
            await self.mailer.send(
                email,
                EMAIL_SUBJECT.format(code=code),
                EMAIL_BODY.format(code=code, minutes=self.code_ttl_minutes),
            )
        except MailError:
            return CodeRequestResult(status="mail_failed", email=email)

        return CodeRequestResult(status="sent", email=email, code_id=code_id)

    def check_code(
        self, chat_id: int, code: str, now: Optional[int] = None
    ) -> CodeCheckResult:
        now = int(time.time()) if now is None else now
        code = (code or "").strip()

        row = self.store.active_code(chat_id, now)
        if row is None:
            return CodeCheckResult(status="missing")

        if row.attempts >= self.max_attempts:
            return CodeCheckResult(status="locked", email=row.email)

        if not self.store.matches(row, code):
            attempts = self.store.register_attempt(row.id)
            left = max(0, self.max_attempts - attempts)
            if left == 0:
                return CodeCheckResult(status="locked", email=row.email)
            return CodeCheckResult(status="wrong", email=row.email, attempts_left=left)

        self.store.consume_code(row.id)
        self.store.set_verified(chat_id, row.email, self.verified_minutes * 60, now)
        return CodeCheckResult(status="ok", email=row.email)
