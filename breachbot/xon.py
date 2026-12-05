"""بديل مجاني لمفتاح HIBP: XposedOrNot (من غير مفتاح).

الحدود المجانية لكل IP: 25 طلب في الساعة و100 في اليوم. كفاية للتجربة
والاستخدام الشخصي، مش لبوت عام كبير.
"""
from __future__ import annotations

from typing import Any

from .hibp import Breach

XON_URL = "https://api.xposedornot.com/v1/breach-analytics"


def parse_xon(payload: Any) -> list[Breach]:
    if not isinstance(payload, dict) or payload.get("Error"):
        return []
    details = (payload.get("ExposedBreaches") or {}).get("breaches_details") or []
    out: list[Breach] = []
    for item in details:
        if not isinstance(item, dict):
            continue
        classes = [c.strip() for c in str(item.get("xposed_data") or "").split(";") if c.strip()]
        year = str(item.get("xposed_date") or "")
        out.append(
            Breach(
                name=str(item.get("breach") or ""),
                title=str(item.get("breach") or ""),
                domain=str(item.get("domain") or ""),
                breach_date=year if len(year) == 4 else "",
                pwn_count=int(item.get("xposed_records") or 0),
                data_classes=classes,
                is_verified=str(item.get("verified")).lower() == "yes",
            )
        )
    out.sort(key=lambda b: b.breach_date, reverse=True)
    return out
