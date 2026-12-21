import hashlib
import hmac
import os
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .normalize import normalize
from .tokens import TOKEN_RE, format_token
from .types import DataType

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    user_hash TEXT NOT NULL,
    token TEXT NOT NULL,
    type TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (user_hash, token)
);
CREATE UNIQUE INDEX IF NOT EXISTS entries_fp ON entries (user_hash, fingerprint);
"""

_MIN_SUFFIX = 4
_MAX_SUFFIX = 16


@dataclass(frozen=True)
class VaultEntry:
    token: str
    type: DataType
    value: str


class VaultUnavailable(Exception):
    pass


class Vault:
    def __init__(
        self,
        path: str | Path,
        master_key: bytes,
        ttl_seconds: int = 30 * 24 * 3600,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if len(master_key) < 32:
            raise ValueError("master_key must be at least 32 bytes")
        self._master = master_key
        self._ttl = ttl_seconds
        self._clock = clock
        try:
            self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
            self._db.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise VaultUnavailable("vault storage unavailable") from exc

    def _derive(self, user: str, purpose: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=purpose + b"|" + user.encode()
        ).derive(self._master)

    def _user_hash(self, user: str) -> str:
        return hmac.new(self._derive(user, b"user"), b"id", hashlib.sha256).hexdigest()

    def tokenize(self, user: str, type: DataType, value: str) -> str:
        normalized = normalize(type, value)
        digest = hmac.new(
            self._derive(user, b"token"), f"{type.value}|{normalized}".encode(), hashlib.sha256
        ).hexdigest()
        user_hash = self._user_hash(user)
        fingerprint = digest
        expires = self._clock() + self._ttl
        try:
            row = self._db.execute(
                "SELECT token FROM entries WHERE user_hash = ? AND fingerprint = ?",
                (user_hash, fingerprint),
            ).fetchone()
            if row:
                self._db.execute(
                    "UPDATE entries SET expires_at = ? WHERE user_hash = ? AND token = ?",
                    (expires, user_hash, row[0]),
                )
                return row[0]
            aead = AESGCM(self._derive(user, b"enc"))
            for length in range(_MIN_SUFFIX, _MAX_SUFFIX + 1):
                token = format_token(type, digest[:length])
                taken = self._db.execute(
                    "SELECT 1 FROM entries WHERE user_hash = ? AND token = ?", (user_hash, token)
                ).fetchone()
                if taken:
                    continue
                nonce = os.urandom(12)
                ciphertext = aead.encrypt(nonce, value.encode(), token.encode())
                self._db.execute(
                    "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (user_hash, token, type.value, fingerprint, nonce, ciphertext, expires),
                )
                return token
        except sqlite3.Error as exc:
            raise VaultUnavailable("vault storage unavailable") from exc
        raise VaultUnavailable("no free substitute suffix")

    def resolve(self, user: str, token: str) -> VaultEntry | None:
        if not TOKEN_RE.fullmatch(token):
            return None
        try:
            row = self._db.execute(
                "SELECT type, nonce, ciphertext, expires_at FROM entries "
                "WHERE user_hash = ? AND token = ?",
                (self._user_hash(user), token),
            ).fetchone()
        except sqlite3.Error as exc:
            raise VaultUnavailable("vault storage unavailable") from exc
        if row is None or row[3] <= self._clock():
            return None
        return VaultEntry(token, DataType(row[0]), self._decrypt(user, token, row[1], row[2]))

    def known(self, user: str) -> list[VaultEntry]:
        try:
            rows = self._db.execute(
                "SELECT token, type, nonce, ciphertext FROM entries "
                "WHERE user_hash = ? AND expires_at > ?",
                (self._user_hash(user), self._clock()),
            ).fetchall()
        except sqlite3.Error as exc:
            raise VaultUnavailable("vault storage unavailable") from exc
        return [VaultEntry(t, DataType(ty), self._decrypt(user, t, n, c)) for t, ty, n, c in rows]

    def _decrypt(self, user: str, token: str, nonce: bytes, ciphertext: bytes) -> str:
        return (
            AESGCM(self._derive(user, b"enc")).decrypt(nonce, ciphertext, token.encode()).decode()
        )

    def close(self) -> None:
        self._db.close()
