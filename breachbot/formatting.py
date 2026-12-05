"""تجهيز نص النتيجة. دوال خالصة، سهلة الاختبار."""
from __future__ import annotations

from typing import Iterable, Sequence

from .hibp import Breach
from .texts import MONTHS_AR, translate_data_classes

TELEGRAM_LIMIT = 4096
CHUNK_LIMIT = 3500


def format_date(value: str) -> str:
    """'2019-05-14' -> 'مايو 2019'. بيرجع النص زي ما هو لو الشكل مختلف."""
    if len(value) < 7 or value[4] != "-":
        return value
    try:
        year = int(value[:4])
        month = int(value[5:7])
    except ValueError:
        return value
    if not 1 <= month <= 12:
        return value
    return f"{MONTHS_AR[month - 1]} {year}"


def format_count(count: int) -> str:
    if count >= 1_000_000:
        return f"{count / 1_000_000:.1f} مليون".replace(".0 ", " ")
    if count >= 1000:
        return f"{count / 1000:.0f} ألف"
    return str(count)


def format_breach_report(email: str, breaches: Sequence[Breach]) -> str:
    if not breaches:
        return (
            f"مفيش تسريبات معروفة على {email} في قاعدة Have I Been Pwned.\n\n"
            "ده مش ضمان إن الإيميل مش مسرب في حاجة مش منشورة. لو الإيميل قديم، "
            "أو مستخدم في مواقع كتير، غيّر الباسوردات المهمة من وقت للتاني."
        )

    total = len(breaches)
    with_passwords = sum(1 for b in breaches if b.has_passwords)
    lines: list[str] = []
    lines.append(f"الإيميل {email} ظهر في {total} تسريب.")
    if with_passwords:
        lines.append(
            f"منهم {with_passwords} تسريب فيهم باسوردات. أي باسورد استخدمته على "
            "المواقع دي اعتبره مكشوف."
        )
    lines.append("")

    for index, breach in enumerate(breaches, start=1):
        date = format_date(breach.breach_date)
        title = breach.title or breach.name
        head = f"{index}. {title}"
        if date:
            head += f" ({date})"
        lines.append(head)

        if breach.domain:
            lines.append(f"   الموقع: {breach.domain}")

        classes = translate_data_classes(breach.data_classes)
        if classes:
            shown = classes[:8]
            extra = len(classes) - len(shown)
            text = "، ".join(shown)
            if extra > 0:
                text += f" وكمان {extra} نوع تاني"
            lines.append(f"   اللي اتسرب: {text}")

        if breach.pwn_count:
            lines.append(f"   عدد الحسابات في التسريب: {format_count(breach.pwn_count)}")

        if breach.has_passwords:
            lines.append("   ⚠️ فيه باسوردات: غيّر الباسورد على الموقع ده لو لسه شغال.")

        if breach.is_sensitive:
            lines.append("   (تسريب حساس: HIBP مابيعرضش تفاصيله للعامة)")

        lines.append("")

    lines.append(
        "الخطوات: غيّر الباسورد في المواقع دي، ومتستخدمش نفس الباسورد في مكانين، "
        "وفعّل التحقق بخطوتين على إيميلك الأساسي."
    )
    return "\n".join(lines).strip()


def chunk_text(text: str, limit: int = CHUNK_LIMIT) -> list[str]:
    """تقسيم رسالة طويلة لرسايل تليجرام من غير ما تقطع سطر في نصه."""
    if len(text) <= limit:
        return [text]

    chunks: list[str] = []
    current: list[str] = []
    size = 0

    for paragraph in text.split("\n"):
        piece = paragraph + "\n"
        if size + len(piece) > limit and current:
            chunks.append("".join(current).rstrip("\n"))
            current = []
            size = 0
        # سطر واحد أطول من الحد نفسه
        while len(piece) > limit:
            if current:
                chunks.append("".join(current).rstrip("\n"))
                current = []
                size = 0
            chunks.append(piece[:limit])
            piece = piece[limit:]
        current.append(piece)
        size += len(piece)

    if current:
        chunks.append("".join(current).rstrip("\n"))
    return [c for c in chunks if c]


def split_message(text: str, limit: int = CHUNK_LIMIT) -> list[str]:
    chunks = chunk_text(text, limit)
    total = len(chunks)
    if total == 1:
        return chunks
    return [f"({i}/{total})\n{chunk}" for i, chunk in enumerate(chunks, start=1)]
