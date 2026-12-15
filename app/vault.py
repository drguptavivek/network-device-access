"""In-memory unlock state: encryption key, agent tokens, admin sessions, unlock rate limiting.

Nothing in this module is persisted. A process restart therefore always starts locked,
with no agent tokens and no admin sessions.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Callable

from . import crypto
from .config import Settings
from .db import Database


class VaultLocked(Exception):
    pass


class NotInitialized(Exception):
    pass


class RateLimited(Exception):
    def __init__(self, retry_after: int):
        super().__init__(f"Too many failed attempts; retry in {retry_after}s")
        self.retry_after = retry_after


class BadPassphrase(Exception):
    pass


@dataclass
class AgentToken:
    id: str
    name: str
    created_at: datetime
    expires_at: datetime
    device_ids: frozenset[str] | None  # None = all devices
    token_hash: str = field(repr=False)

    def expired(self) -> bool:
        return datetime.now(UTC) >= self.expires_at

    def allows(self, device_id: str) -> bool:
        return self.device_ids is None or device_id in self.device_ids

    @property
    def actor(self) -> str:
        return f"token:{self.id}:{self.name}"


@dataclass
class AdminSession:
    csrf: str
    last_seen: float


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


class Vault:
    FREE_ATTEMPTS = 5
    MAX_BACKOFF = 900  # seconds

    def __init__(self, settings: Settings, db: Database):
        self.settings = settings
        self.db = db
        self._key: bytearray | None = None
        self._tokens: dict[str, AgentToken] = {}  # token_hash -> token
        self._admin: dict[str, AdminSession] = {}  # session id -> session
        self._failures = 0
        self._blocked_until = 0.0
        self._lock = threading.RLock()
        self._on_lock: list[Callable[[], None]] = []

    # --- state ------------------------------------------------------------
    @property
    def initialized(self) -> bool:
        return self.db.get_meta("kdf_salt") is not None

    @property
    def unlocked(self) -> bool:
        return self._key is not None

    def key(self) -> bytearray:
        key = self._key
        if key is None:
            raise VaultLocked()
        return key

    def on_lock(self, callback: Callable[[], None]) -> None:
        self._on_lock.append(callback)

    # --- setup / unlock / lock ---------------------------------------------
    def check_passphrase_strength(self, passphrase: str) -> None:
        minimum = self.settings.min_passphrase_length
        if len(passphrase) < minimum:
            raise BadPassphrase(f"Passphrase must be at least {minimum} characters")
        if passphrase.isdigit():
            raise BadPassphrase("A numeric PIN is too weak; use a passphrase")
        if len(set(passphrase)) < 6:
            raise BadPassphrase("Passphrase has too few distinct characters")

    def initialize(self, passphrase: str) -> str:
        """First-run setup. Returns an admin session id."""
        with self._lock:
            if self.initialized:
                raise BadPassphrase("Credential store is already initialized")
            self.check_passphrase_strength(passphrase)
            ops, mem = crypto.KDF_PROFILES[self.settings.kdf_strength]
            salt = crypto.new_salt()
            key = crypto.derive_key(passphrase, salt, ops, mem)
            self.db.set_meta("kdf_ops", str(ops).encode())
            self.db.set_meta("kdf_mem", str(mem).encode())
            self.db.set_meta("verifier", crypto.encrypt(key, crypto.VERIFIER_PLAINTEXT, b"verifier"))
            self.db.set_meta("kdf_salt", salt)  # written last: marks setup complete
            self._key = key
            return self._new_admin_session()

    def _check_rate_limit(self) -> None:
        remaining = self._blocked_until - time.monotonic()
        if remaining > 0:
            raise RateLimited(int(remaining) + 1)

    def _record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.FREE_ATTEMPTS:
            delay = min(2 ** (self._failures - self.FREE_ATTEMPTS + 1), self.MAX_BACKOFF)
            self._blocked_until = time.monotonic() + delay

    def unlock(self, passphrase: str) -> str:
        """Unlock (or re-authenticate the admin while unlocked). Returns an admin session id."""
        with self._lock:
            if not self.initialized:
                raise NotInitialized()
            self._check_rate_limit()
            salt = self.db.get_meta("kdf_salt")
            ops = int(self.db.get_meta("kdf_ops"))
            mem = int(self.db.get_meta("kdf_mem"))
            key = crypto.derive_key(passphrase, salt, ops, mem)
            try:
                ok = hmac.compare_digest(
                    crypto.decrypt(key, self.db.get_meta("verifier"), b"verifier"),
                    crypto.VERIFIER_PLAINTEXT,
                )
            except crypto.DecryptionError:
                ok = False
            if not ok:
                _zero(key)
                self._record_failure()
                raise BadPassphrase("Incorrect passphrase")
            self._failures = 0
            self._blocked_until = 0.0
            if self._key is None:
                self._key = key
            else:
                _zero(key)
            return self._new_admin_session()

    def lock(self) -> None:
        with self._lock:
            for callback in self._on_lock:
                try:
                    callback()
                except Exception:  # noqa: BLE001 - locking must always complete
                    pass
            if self._key is not None:
                _zero(self._key)
            self._key = None
            self._tokens.clear()
            self._admin.clear()

    # --- admin sessions ----------------------------------------------------
    def _new_admin_session(self) -> str:
        sid = secrets.token_urlsafe(32)
        self._admin[sid] = AdminSession(csrf=secrets.token_urlsafe(32), last_seen=time.monotonic())
        return sid

    def admin_session(self, sid: str | None) -> AdminSession | None:
        if not sid or not self.unlocked:
            return None
        with self._lock:
            session = self._admin.get(sid)
            if session is None:
                return None
            if time.monotonic() - session.last_seen > self.settings.admin_session_idle_minutes * 60:
                del self._admin[sid]
                return None
            session.last_seen = time.monotonic()
            return session

    def end_admin_session(self, sid: str) -> None:
        with self._lock:
            self._admin.pop(sid, None)

    # --- agent tokens ------------------------------------------------------
    def create_token(self, name: str, ttl_minutes: int, device_ids: list[str] | None) -> tuple[str, AgentToken]:
        if not self.unlocked:
            raise VaultLocked()
        ttl = max(1, min(ttl_minutes, self.settings.max_token_ttl_minutes))
        raw = "cgw_" + secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        token = AgentToken(
            id=secrets.token_hex(4),
            name=name.strip()[:64] or "unnamed",
            created_at=now,
            expires_at=now + timedelta(minutes=ttl),
            device_ids=None if device_ids is None else frozenset(device_ids),  # [] allows none
            token_hash=_hash_token(raw),
        )
        with self._lock:
            self._tokens[token.token_hash] = token
        return raw, token

    def authenticate(self, raw: str | None) -> AgentToken | None:
        if not raw or not self.unlocked:
            return None
        with self._lock:
            token = self._tokens.get(_hash_token(raw))
            if token is None:
                return None
            if token.expired():
                del self._tokens[token.token_hash]
                return None
            return token

    def list_tokens(self) -> list[AgentToken]:
        with self._lock:
            for t in [t for t in self._tokens.values() if t.expired()]:
                del self._tokens[t.token_hash]
            return sorted(self._tokens.values(), key=lambda t: t.created_at, reverse=True)

    def revoke_token(self, token_id: str) -> bool:
        with self._lock:
            for h, t in list(self._tokens.items()):
                if t.id == token_id:
                    del self._tokens[h]
                    return True
        return False


def _zero(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0
