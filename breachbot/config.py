"""إعدادات البوت، كلها من متغيرات البيئة (أو من ملف .env)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """خطأ في الإعدادات، ورسالته بتتوضح للمستخدم."""


def load_dotenv(path: str = ".env") -> None:
    """لودر بسيط لملف .env، من غير مكتبات زيادة.

    مابيستبدلش متغيرات البيئة الموجودة أصلاً، عشان الإعدادات اللي جاية من
    الاستضافة (Render / Fly) تفضل هي الأولى.
    """
    file = Path(path)
    if not file.is_file():
        return
    for raw_line in file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} لازم يكون رقم صحيح، لكن قيمته {raw!r}") from exc


def _get_optional_int(name: str) -> int | None:
    raw = os.getenv(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} لازم يكون رقم صحيح، لكن قيمته {raw!r}") from exc


@dataclass(frozen=True)
class Config:
    bot_token: str
    hibp_api_key: str | None
    smtp_host: str | None
    smtp_port: int
    smtp_user: str | None
    smtp_password: str | None
    smtp_from: str | None
    smtp_security: str  # "starttls" | "ssl" | "none"
    db_path: str
    admin_chat_id: int | None
    port: int | None
    code_ttl_minutes: int
    max_code_attempts: int
    codes_per_hour: int
    lookups_per_hour: int
    verified_minutes: int

    @property
    def email_check_enabled(self) -> bool:
        """فحص الإيميل محتاج مفتاح HIBP مدفوع. من غيره البوت بيقول للناس كده."""
        return True  # من غير مفتاح HIBP بنستخدم XposedOrNot المجاني

    @property
    def mail_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @classmethod
    def from_env(cls) -> "Config":
        token = os.getenv("BOT_TOKEN", "").strip()
        if not token:
            raise ConfigError(
                "مفيش BOT_TOKEN. خده من @BotFather على تليجرام وحطه في .env"
            )

        security = os.getenv("SMTP_SECURITY", "starttls").strip().lower()
        if security not in {"starttls", "ssl", "none"}:
            raise ConfigError("SMTP_SECURITY لازم يكون starttls أو ssl أو none")

        smtp_port_default = 465 if security == "ssl" else 587

        return cls(
            bot_token=token,
            hibp_api_key=(os.getenv("HIBP_API_KEY", "").strip() or None),
            smtp_host=(os.getenv("SMTP_HOST", "").strip() or None),
            smtp_port=_get_int("SMTP_PORT", smtp_port_default),
            smtp_user=(os.getenv("SMTP_USER", "").strip() or None),
            smtp_password=(os.getenv("SMTP_PASSWORD", "").strip() or None),
            smtp_from=(os.getenv("SMTP_FROM", "").strip() or None),
            smtp_security=security,
            db_path=os.getenv("DB_PATH", "breachbot.sqlite3").strip() or "breachbot.sqlite3",
            admin_chat_id=_get_optional_int("ADMIN_CHAT_ID"),
            port=_get_optional_int("PORT"),
            code_ttl_minutes=_get_int("CODE_TTL_MINUTES", 15),
            max_code_attempts=_get_int("MAX_CODE_ATTEMPTS", 5),
            codes_per_hour=_get_int("CODES_PER_HOUR", 3),
            lookups_per_hour=_get_int("LOOKUPS_PER_HOUR", 20),
            verified_minutes=_get_int("VERIFIED_MINUTES", 30),
        )
