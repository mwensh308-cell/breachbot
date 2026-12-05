"""التخزين: SQLite محلي، مافيهوش أي بيانات حسابات.

اللي بيتخزن:
  - أكواد التحقق (مشفّرة بـ SHA-256 مع ملح، مش نص صريح)
  - الإيميلات اللي اتأكد صاحبها (لكل شات، وبينتهي بعد مدة)
  - عدادات بسيطة لحدود الاستخدام (من غير أي محتوى)

اللي مابيتخزنش خالص: الباسوردات، نص الرسائل، أو أي بيانات من التسريبات.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS email_codes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id     INTEGER NOT NULL,
    email       TEXT    NOT NULL,
    code_hash   TEXT    NOT NULL,
    salt        TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    consumed    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_codes_chat ON email_codes (chat_id, created_at DESC);

CREATE TABLE IF NOT EXISTS verified_emails (
    chat_id     INTEGER NOT NULL,
    email       TEXT    NOT NULL,
    verified_at INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    PRIMARY KEY (chat_id, email)
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id    INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_chat ON events (chat_id, kind, created_at DESC);
"""


@dataclass
class CodeRow:
    id: int
    chat_id: int
    email: str
    code_hash: str
    salt: str
    created_at: int
    expires_at: int
    attempts: int
    consumed: int

    @property
    def is_expired(self) -> bool:
        return self.expires_at <= int(time.time())


def hash_code(code: str, salt: str) -> str:
    return hashlib.sha256((salt + code).encode("utf-8")).hexdigest()


def new_code() -> str:
    """كود 6 أرقام من مولّد آمن، مش من random العادي."""
    return f"{secrets.randbelow(1_000_000):06d}"


class Store:
    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- عدادات ----------

    def add_event(self, chat_id: int, kind: str, now: Optional[int] = None) -> None:
        now = int(time.time()) if now is None else now
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (chat_id, kind, created_at) VALUES (?, ?, ?)",
                (chat_id, kind, now),
            )
            self._conn.commit()

    def count_events(
        self, chat_id: int, kind: str, window_seconds: int, now: Optional[int] = None
    ) -> int:
        now = int(time.time()) if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events "
                "WHERE chat_id = ? AND kind = ? AND created_at > ?",
                (chat_id, kind, now - window_seconds),
            ).fetchone()
        return int(row["n"])

    def oldest_event(
        self, chat_id: int, kind: str, window_seconds: int, now: Optional[int] = None
    ) -> Optional[int]:
        now = int(time.time()) if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT MIN(created_at) AS ts FROM events "
                "WHERE chat_id = ? AND kind = ? AND created_at > ?",
                (chat_id, kind, now - window_seconds),
            ).fetchone()
        return int(row["ts"]) if row and row["ts"] is not None else None

    # ---------- أكواد التحقق ----------

    def create_code(
        self,
        chat_id: int,
        email: str,
        code: str,
        ttl_seconds: int,
        now: Optional[int] = None,
    ) -> int:
        now = int(time.time()) if now is None else now
        salt = secrets.token_hex(16)
        with self._lock:
            # أي كود قديم لنفس الشات يتلغي، عشان يبقى فيه كود شغال واحد بس
            self._conn.execute(
                "UPDATE email_codes SET consumed = 1 WHERE chat_id = ? AND consumed = 0",
                (chat_id,),
            )
            cur = self._conn.execute(
                "INSERT INTO email_codes "
                "(chat_id, email, code_hash, salt, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (chat_id, email, hash_code(code, salt), salt, now, now + ttl_seconds),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def active_code(self, chat_id: int, now: Optional[int] = None) -> Optional[CodeRow]:
        now = int(time.time()) if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM email_codes "
                "WHERE chat_id = ? AND consumed = 0 AND expires_at > ? "
                "ORDER BY id DESC LIMIT 1",
                (chat_id, now),
            ).fetchone()
        return CodeRow(**dict(row)) if row else None

    def register_attempt(self, code_id: int) -> int:
        with self._lock:
            self._conn.execute(
                "UPDATE email_codes SET attempts = attempts + 1 WHERE id = ?", (code_id,)
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT attempts FROM email_codes WHERE id = ?", (code_id,)
            ).fetchone()
        return int(row["attempts"])

    def consume_code(self, code_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE email_codes SET consumed = 1 WHERE id = ?", (code_id,)
            )
            self._conn.commit()

    def matches(self, row: CodeRow, code: str) -> bool:
        return hmac.compare_digest(row.code_hash, hash_code(code, row.salt))

    # ---------- الإيميلات المتأكد منها ----------

    def set_verified(
        self,
        chat_id: int,
        email: str,
        ttl_seconds: int,
        now: Optional[int] = None,
    ) -> None:
        now = int(time.time()) if now is None else now
        with self._lock:
            self._conn.execute(
                "INSERT INTO verified_emails (chat_id, email, verified_at, expires_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(chat_id, email) DO UPDATE SET "
                "verified_at = excluded.verified_at, expires_at = excluded.expires_at",
                (chat_id, email, now, now + ttl_seconds),
            )
            self._conn.commit()

    def get_verified(self, chat_id: int, now: Optional[int] = None) -> Optional[str]:
        now = int(time.time()) if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT email FROM verified_emails "
                "WHERE chat_id = ? AND expires_at > ? "
                "ORDER BY verified_at DESC LIMIT 1",
                (chat_id, now),
            ).fetchone()
        return row["email"] if row else None

    # ---------- صيانة ----------

    def purge_expired(self, now: Optional[int] = None) -> None:
        now = int(time.time()) if now is None else now
        with self._lock:
            self._conn.execute("DELETE FROM email_codes WHERE expires_at < ?", (now - 86400,))
            self._conn.execute("DELETE FROM verified_emails WHERE expires_at < ?", (now,))
            self._conn.execute("DELETE FROM events WHERE created_at < ?", (now - 7 * 86400,))
            self._conn.commit()

    def delete_chat(self, chat_id: int) -> None:
        """/delete: كل حاجة عن الشات ده تتمسح."""
        with self._lock:
            self._conn.execute("DELETE FROM email_codes WHERE chat_id = ?", (chat_id,))
            self._conn.execute("DELETE FROM verified_emails WHERE chat_id = ?", (chat_id,))
            self._conn.execute("DELETE FROM events WHERE chat_id = ?", (chat_id,))
            self._conn.commit()
