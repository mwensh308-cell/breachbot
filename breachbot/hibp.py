"""التعامل مع Have I Been Pwned.

حاجتين مختلفين خالص:
  - فحص الإيميل: محتاج مفتاح مدفوع (خطة Core).
  - فحص الباسورد: مجاني ومن غير مفتاح، وبـ k-anonymity — أول 5 حروف من
    بصمة SHA-1 بس هي اللي بتتبعت، والباسورد نفسه مابيسيبش الجهاز أبداً.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

import httpx

BREACHES_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
PASSWORDS_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "HekayatLa3BreachBot/1.0"


class HibpError(Exception):
    """خطأ عام في الاتصال بـ HIBP."""


class MissingApiKey(HibpError):
    """البوت متظبطش بمفتاح HIBP، ففحص الإيميل مقفول."""


class InvalidApiKey(HibpError):
    """المفتاح مرفوض (401)."""


class RateLimited(HibpError):
    """429 من HIBP."""

    def __init__(self, retry_after: Optional[int] = None) -> None:
        super().__init__("rate limited")
        self.retry_after = retry_after


@dataclass
class Breach:
    name: str
    title: str
    domain: str = ""
    breach_date: str = ""
    pwn_count: int = 0
    data_classes: list[str] = field(default_factory=list)
    is_verified: bool = False
    is_sensitive: bool = False

    @property
    def has_passwords(self) -> bool:
        return any(dc.lower() == "passwords" for dc in self.data_classes)

    @property
    def year(self) -> str:
        return self.breach_date[:4] if len(self.breach_date) >= 4 else ""


def normalize_email(raw: str) -> Optional[str]:
    """تنضيف بسيط للإيميل. بيرجع None لو الشكل مش إيميل أصلاً."""
    if not isinstance(raw, str):
        return None
    email = raw.strip().strip("<>").strip().lower()
    if not email or len(email) > 254:
        return None
    if email.count("@") != 1:
        return None
    local, _, domain = email.partition("@")
    if not local or len(local) > 64:
        return None
    if not domain or "." not in domain or domain.startswith(".") or domain.endswith("."):
        return None
    if ".." in domain or " " in email:
        return None
    for bad in '<>"\'(),;:\\/':
        if bad in email:
            return None
    tld = domain.rsplit(".", 1)[-1]
    if len(tld) < 2 or not tld.isalpha():
        return None
    return email


def parse_breaches(payload: Any) -> list[Breach]:
    if not isinstance(payload, list):
        return []
    breaches: list[Breach] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        classes = item.get("DataClasses") or []
        breaches.append(
            Breach(
                name=str(item.get("Name") or ""),
                title=str(item.get("Title") or item.get("Name") or ""),
                domain=str(item.get("Domain") or ""),
                breach_date=str(item.get("BreachDate") or ""),
                pwn_count=int(item.get("PwnCount") or 0),
                data_classes=[str(c) for c in classes if isinstance(c, str)],
                is_verified=bool(item.get("IsVerified")),
                is_sensitive=bool(item.get("IsSensitive")),
            )
        )
    # الأحدث الأول
    breaches.sort(key=lambda b: b.breach_date, reverse=True)
    return breaches


def sha1_hex(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest().upper()


def parse_range_response(text: str, suffix: str) -> int:
    """رد Pwned Passwords: سطور 'SUFFIX:COUNT'. بيرجع عدد المرات (0 لو مش موجود)."""
    suffix = suffix.upper()
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix:
            try:
                return int(count.strip())
            except ValueError:
                return 0
    return 0


class HibpClient:
    def __init__(
        self,
        api_key: Optional[str],
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        timeout: float = 20.0,
    ) -> None:
        self._api_key = api_key
        self._transport = transport
        self._timeout = timeout

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self._timeout, transport=self._transport, follow_redirects=True
        )

    async def breaches(self, email: str) -> list[Breach]:
        if not self._api_key:
            return await self._xon_breaches(email)
        url = BREACHES_URL.format(email=email)
        headers = {"hibp-api-key": self._api_key, "user-agent": USER_AGENT}
        params = {"truncateResponse": "false"}
        async with self._client() as client:
            try:
                resp = await client.get(url, headers=headers, params=params)
            except httpx.HTTPError as exc:
                raise HibpError(f"network: {exc}") from exc

        if resp.status_code == 200:
            return parse_breaches(resp.json())
        if resp.status_code == 404:
            return []
        if resp.status_code == 401:
            raise InvalidApiKey()
        if resp.status_code == 429:
            retry = resp.headers.get("retry-after")
            try:
                retry_after = int(retry) if retry else None
            except ValueError:
                retry_after = None
            raise RateLimited(retry_after)
        raise HibpError(f"HTTP {resp.status_code}")

    async def _xon_breaches(self, email: str) -> list[Breach]:
        from .xon import XON_URL, parse_xon

        async with self._client() as client:
            try:
                resp = await client.get(
                    XON_URL, params={"email": email}, headers={"user-agent": USER_AGENT}
                )
            except httpx.HTTPError as exc:
                raise HibpError(f"network: {exc}") from exc
        if resp.status_code == 404:
            return []
        if resp.status_code == 429:
            raise RateLimited(3600)
        if resp.status_code != 200:
            raise HibpError(f"HTTP {resp.status_code}")
        try:
            return parse_xon(resp.json())
        except ValueError as exc:
            raise HibpError("bad json") from exc

    async def password_count(self, password: str) -> int:
        digest = sha1_hex(password)
        prefix, suffix = digest[:5], digest[5:]
        url = PASSWORDS_URL.format(prefix=prefix)
        headers = {"user-agent": USER_AGENT, "Add-Padding": "true"}
        async with self._client() as client:
            try:
                resp = await client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                raise HibpError(f"network: {exc}") from exc
        if resp.status_code == 429:
            retry = resp.headers.get("retry-after")
            try:
                retry_after = int(retry) if retry else None
            except ValueError:
                retry_after = None
            raise RateLimited(retry_after)
        if resp.status_code != 200:
            raise HibpError(f"HTTP {resp.status_code}")
        return parse_range_response(resp.text, suffix)
