"""بوت تليجرام بيقولك إيميلك ظهر في أنهي تسريبات، وبيفحص باسورداتك بأمان.

التشغيل: python bot.py  (بعد ما تحط الإعدادات في .env)
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from telegram import ReplyKeyboardMarkup, Update
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from breachbot import texts
from breachbot.config import Config, ConfigError, load_dotenv
from breachbot.formatting import format_breach_report, split_message
from breachbot.hibp import (
    HibpClient,
    HibpError,
    InvalidApiKey,
    MissingApiKey,
    RateLimited,
    normalize_email,
)
from breachbot.mailer import SmtpMailer
from breachbot.store import Store
from breachbot.verification import VerificationService

log = logging.getLogger("breachbot")

PHONE_RE = re.compile(r"^\+?[\d\s\-()]{7,20}$")

STATE_EMAIL = "email"
STATE_CODE = "code"
STATE_PASSWORD = "password"


# ---------------------------------------------------------------- أدوات


def keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        [
            [texts.BTN_EMAIL, texts.BTN_PASSWORD],
            [texts.BTN_HELP, texts.BTN_DELETE],
        ],
        resize_keyboard=True,
    )


async def reply(update: Update, text: str, with_keyboard: bool = False) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        text, reply_markup=keyboard() if with_keyboard else None
    )


async def reply_long(update: Update, text: str) -> None:
    """رسايل طويلة بتتقطع على حدود تليجرام."""
    for chunk in split_message(text):
        await reply(update, chunk)


def looks_like_phone(text: str) -> bool:
    cleaned = text.strip()
    digits = sum(c.isdigit() for c in cleaned)
    return bool(PHONE_RE.match(cleaned)) and digits >= 7


def notify_admin(app: Application, text: str) -> None:
    admin_id = app.bot_data["config"].admin_chat_id
    if not admin_id:
        return
    try:
        asyncio.get_running_loop().create_task(
            app.bot.send_message(chat_id=admin_id, text=text)
        )
    except RuntimeError:
        log.warning("admin notice skipped: %s", text)


# ---------------------------------------------------------------- أوامر


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data.clear()
    await reply(update, texts.WELCOME, with_keyboard=True)


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await reply(update, texts.HELP, with_keyboard=True)


async def cmd_delete(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data.clear()
    store: Store = context.application.bot_data["store"]
    store.delete_chat(update.effective_chat.id)
    await reply(update, texts.DELETED, with_keyboard=True)


async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data.clear()
    await reply(update, "تمام، لغيت العملية.", with_keyboard=True)


# ---------------------------------------------------------------- فحص الإيميل


async def start_email_flow(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    if not config.email_check_enabled:
        await reply(update, texts.EMAIL_CHECK_DISABLED, with_keyboard=True)
        return
    if not config.mail_enabled:
        await reply(update, texts.MAIL_DISABLED, with_keyboard=True)
        return
    context.user_data["state"] = STATE_EMAIL
    await reply(update, texts.ASK_EMAIL, with_keyboard=True)


async def handle_email_input(
    update: Update, context: ContextTypes.DEFAULT_TYPE, text: str
) -> None:
    config: Config = context.application.bot_data["config"]
    store: Store = context.application.bot_data["store"]
    verification: VerificationService = context.application.bot_data["verification"]

    email = normalize_email(text)
    if email is None:
        await reply(update, texts.BAD_EMAIL, with_keyboard=True)
        return

    chat_id = update.effective_chat.id

    # لو الإيميل ده متأكد منه لسه، منبعتش كود جديد
    verified = store.get_verified(chat_id)
    if verified == email:
        context.user_data["state"] = None
        await run_email_lookup(update, context, email)
        return

    result = await verification.request_code(chat_id, email)

    if result.status == "sent":
        context.user_data["state"] = STATE_CODE
        context.user_data["email"] = email
        await reply(
            update,
            texts.ASK_CODE.format(
                email=email, minutes=config.code_ttl_minutes
            ),
            with_keyboard=True,
        )
    elif result.status == "rate_limited":
        context.user_data["state"] = None
        await reply(
            update,
            texts.CODE_RATE_LIMITED.format(minutes=result.retry_in_minutes),
            with_keyboard=True,
        )
    elif result.status == "mail_disabled":
        context.user_data["state"] = None
        await reply(update, texts.MAIL_DISABLED, with_keyboard=True)
    else:
        context.user_data["state"] = STATE_EMAIL
        await reply(update, texts.MAIL_FAILED, with_keyboard=True)


async def handle_code_input(
    update: Update, context: ContextTypes.DEFAULT_TYPE, text: str
) -> None:
    verification: VerificationService = context.application.bot_data["verification"]
    config: Config = context.application.bot_data["config"]
    chat_id = update.effective_chat.id

    result = verification.check_code(chat_id, text)

    if result.status == "ok":
        context.user_data["state"] = None
        context.user_data.pop("email", None)
        await reply(update, "تمام، الإيميل اتأكد ✅", with_keyboard=True)
        await run_email_lookup(update, context, result.email)
    elif result.status == "wrong":
        await reply(
            update,
            texts.CODE_WRONG.format(left=result.attempts_left),
            with_keyboard=True,
        )
    elif result.status == "locked":
        context.user_data["state"] = None
        await reply(update, texts.CODE_LOCKED, with_keyboard=True)
    elif result.status == "expired":
        context.user_data["state"] = None
        await reply(update, texts.CODE_EXPIRED, with_keyboard=True)
    else:
        context.user_data["state"] = None
        await reply(update, texts.CODE_MISSING, with_keyboard=True)


async def run_email_lookup(
    update: Update, context: ContextTypes.DEFAULT_TYPE, email: str
) -> None:
    config: Config = context.application.bot_data["config"]
    store: Store = context.application.bot_data["store"]
    hibp: HibpClient = context.application.bot_data["hibp"]
    chat_id = update.effective_chat.id

    if store.count_events(chat_id, "lookup", 3600) >= config.lookups_per_hour:
        await reply(update, texts.LOOKUP_RATE_LIMITED, with_keyboard=True)
        return

    await reply(update, "بفحص…")
    try:
        breaches = await hibp.breaches(email)
    except MissingApiKey:
        await reply(update, texts.EMAIL_CHECK_DISABLED, with_keyboard=True)
        return
    except InvalidApiKey:
        log.error("HIBP rejected the API key")
        notify_admin(context.application, "HIBP API key مرفوض (401).")
        await reply(update, texts.ERROR, with_keyboard=True)
        return
    except RateLimited as exc:
        wait = exc.retry_after or 60
        await reply(
            update,
            f"خدمة الفحص مشغولة دلوقتي. جرّب بعد {wait} ثانية.",
            with_keyboard=True,
        )
        return
    except HibpError:
        log.exception("HIBP lookup failed")
        await reply(update, texts.ERROR, with_keyboard=True)
        return

    store.add_event(chat_id, "lookup")
    await reply_long(update, format_breach_report(email, breaches))


# ---------------------------------------------------------------- فحص الباسورد


async def start_password_flow(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    context.user_data["state"] = STATE_PASSWORD
    await reply(update, texts.ASK_PASSWORD, with_keyboard=True)


async def handle_password_input(
    update: Update, context: ContextTypes.DEFAULT_TYPE, text: str
) -> None:
    hibp: HibpClient = context.application.bot_data["hibp"]
    context.user_data["state"] = None

    # رسالة الباسورد تتمسح فوراً من الشات
    try:
        await update.message.delete()
    except Exception:  # noqa: BLE001 - ممكن البوت مالوش صلاحية الحذف
        log.info("could not delete the password message")

    try:
        count = await hibp.password_count(text)
    except RateLimited:
        await reply(update, "خدمة الفحص مشغولة دلوقتي. جرّب بعد دقيقة.")
        return
    except HibpError:
        log.exception("password check failed")
        await reply(update, texts.ERROR)
        return

    if count == 0:
        await reply(update, texts.PASSWORD_CLEAN, with_keyboard=True)
    else:
        await reply(
            update, texts.PASSWORD_FOUND.format(count=count), with_keyboard=True
        )


# ---------------------------------------------------------------- الراوتر


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.message
    if message is None or not message.text:
        return

    chat = update.effective_chat
    if chat.type != "private":
        await message.reply_text("البوت شغال في المحادثة الخاصة بس.")
        return

    text = message.text.strip()
    state: Optional[str] = context.user_data.get("state")

    if text == texts.BTN_EMAIL:
        await start_email_flow(update, context)
        return
    if text == texts.BTN_PASSWORD:
        await start_password_flow(update, context)
        return
    if text == texts.BTN_HELP:
        context.user_data.clear()
        await cmd_help(update, context)
        return
    if text == texts.BTN_DELETE:
        await cmd_delete(update, context)
        return

    if state == STATE_CODE:
        await handle_code_input(update, context, text)
        return
    if state == STATE_PASSWORD:
        await handle_password_input(update, context, text)
        return
    if state == STATE_EMAIL:
        await handle_email_input(update, context, text)
        return

    if re.fullmatch(r"\d{6}", text):
        store: Store = context.application.bot_data["store"]
        if store.active_code(chat.id):
            await handle_code_input(update, context, text)
            return

    if looks_like_phone(text):
        await reply(update, texts.PHONE_NOT_SUPPORTED, with_keyboard=True)
        return

    if normalize_email(text):
        await handle_email_input(update, context, text)
        return

    await reply(update, texts.HELP, with_keyboard=True)


async def on_unknown_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    """أي حاجة بتبدأ بـ / مش أمر معروف: لو إحنا مستنيين باسورد، يبقى هو الباسورد."""
    message = update.message
    if message is None or not message.text:
        return
    if context.user_data.get("state") == STATE_PASSWORD:
        await handle_password_input(update, context, message.text.strip())
        return
    await reply(update, texts.HELP, with_keyboard=True)


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    log.exception("unhandled error", exc_info=context.error)
    notify_admin(context.application, f"خطأ في البوت: {type(context.error).__name__}")


# ---------------------------------------------------------------- التشغيل


def start_health_server(port: int) -> None:
    """سيرفر صغير على PORT، عشان استضافات الويب تفتكر البوت شغال."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:  # noqa: D401
            return

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log.info("health server on :%s", port)


async def post_init(app: Application) -> None:
    from telegram import BotCommand

    await app.bot.set_my_commands(
        [
            BotCommand("start", "ابدأ من الأول"),
            BotCommand("help", "طريقة الاستخدام"),
            BotCommand("delete", "امسح بياناتي"),
            BotCommand("cancel", "الغِ العملية الحالية"),
        ]
    )

    async def janitor() -> None:
        store: Store = app.bot_data["store"]
        while True:
            await asyncio.sleep(6 * 3600)
            try:
                store.purge_expired()
            except Exception:  # noqa: BLE001
                log.exception("purge failed")

    asyncio.get_running_loop().create_task(janitor())


def build_application(config: Config) -> Application:
    store = Store(config.db_path)
    mailer = (
        SmtpMailer(
            config.smtp_host,
            config.smtp_port,
            config.smtp_from,
            username=config.smtp_user,
            password=config.smtp_password,
            security=config.smtp_security,
        )
        if config.mail_enabled
        else None
    )
    verification = VerificationService(
        store,
        mailer,
        code_ttl_minutes=config.code_ttl_minutes,
        max_attempts=config.max_code_attempts,
        codes_per_hour=config.codes_per_hour,
        verified_minutes=config.verified_minutes,
    )

    app = (
        ApplicationBuilder()
        .token(config.bot_token)
        .post_init(post_init)
        .build()
    )
    app.bot_data.update(
        {
            "config": config,
            "store": store,
            "hibp": HibpClient(config.hibp_api_key),
            "verification": verification,
        }
    )

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("delete", cmd_delete))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_handler(MessageHandler(filters.COMMAND, on_unknown_command))
    app.add_error_handler(on_error)
    return app


def main() -> None:
    load_dotenv()
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        level=logging.INFO,
    )

    try:
        config = Config.from_env()
    except ConfigError as exc:
        raise SystemExit(f"إعدادات ناقصة: {exc}") from exc

    if not config.hibp_api_key:
        log.warning("HIBP_API_KEY مش متظبط: فحص الإيميل شغال بـ XposedOrNot المجاني (25 فحص/ساعة).")
    if not config.mail_enabled:
        log.warning("SMTP مش متظبط: مفيش إرسال أكواد تحقق.")

    app = build_application(config)

    base_url = os.getenv("WEBHOOK_URL", "").strip() or os.getenv("RENDER_EXTERNAL_URL", "").strip()
    if base_url and config.port:
        # وضع webhook: مناسب لاستضافات بتنيّم الخدمة (Render المجاني).
        # تليجرام هو اللي بيصحّي البوت بأول رسالة.
        path = hashlib.sha256(config.bot_token.encode()).hexdigest()[:32]
        secret = os.getenv("WEBHOOK_SECRET", "").strip() or None
        log.info("البوت شغال (webhook)")
        app.run_webhook(
            listen="0.0.0.0",
            port=config.port,
            url_path=path,
            webhook_url=f"{base_url.rstrip('/')}/{path}",
            secret_token=secret,
            allowed_updates=Update.ALL_TYPES,
        )
        return

    if config.port:
        start_health_server(config.port)

    log.info("البوت شغال")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
