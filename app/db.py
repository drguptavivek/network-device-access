"""SQLite persistence. Device metadata is plaintext; all secrets live in an encrypted blob."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    device_type TEXT NOT NULL,
    protocols TEXT NOT NULL,
    port INTEGER NOT NULL,
    winrm_port INTEGER,
    platform TEXT,
    username TEXT,
    base_url TEXT,
    host_key TEXT,
    tls_pins TEXT,
    notes TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    use_enable INTEGER NOT NULL DEFAULT 0,
    allow_changes INTEGER NOT NULL DEFAULT 0,
    secrets BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    device_id TEXT,
    detail TEXT,
    success INTEGER NOT NULL,
    duration_ms INTEGER,
    error TEXT
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit_log(ts);
CREATE TABLE IF NOT EXISTS session_transcripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    device_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    opened_at TEXT NOT NULL,
    closed_at TEXT NOT NULL,
    transcript TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS transcripts_owner ON session_transcripts(owner, device_id);
"""

DEVICE_FIELDS = (
    "id", "name", "host", "device_type", "protocols", "port", "winrm_port", "platform", "username",
    "base_url", "host_key", "tls_pins", "notes", "enabled", "use_enable", "allow_changes",
)


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _private_files(path: Path) -> None:
    """Only the gateway's own user may read its data: transcripts, the audit log and the encrypted
    vault. The directory may already exist (e.g. created by an installer with mode 755), and
    SQLite's -wal/-shm files hold the same data as the database."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    if not path.exists():  # created 0600 before SQLite opens it; SQLite gives -wal/-shm the same mode
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    for f in (path, *(path.with_name(path.name + s) for s in ("-wal", "-shm", "-journal"))):
        if f.exists():
            os.chmod(f, 0o600)


class Database:
    def __init__(self, path: Path):
        _private_files(path)
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        _private_files(path)  # the -wal and -shm files now exist too

    @contextmanager
    def _cursor(self):
        with self._lock:
            yield self._conn

    # --- meta -------------------------------------------------------------
    def get_meta(self, key: str) -> bytes | None:
        with self._cursor() as c:
            row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: bytes) -> None:
        with self._cursor() as c:
            c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    # --- devices ----------------------------------------------------------
    def list_devices(self) -> list[dict]:
        with self._cursor() as c:
            rows = c.execute("SELECT * FROM devices ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def get_device(self, device_id: str) -> dict | None:
        with self._cursor() as c:
            row = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        return dict(row) if row else None

    def insert_device(self, data: dict, secrets_blob: bytes | None) -> None:
        ts = now_iso()
        cols = list(DEVICE_FIELDS) + ["secrets", "created_at", "updated_at"]
        vals = [data.get(f) for f in DEVICE_FIELDS] + [secrets_blob, ts, ts]
        with self._cursor() as c:
            c.execute(
                f"INSERT INTO devices({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals
            )

    def update_device(self, device_id: str, data: dict, secrets_blob: bytes | None) -> None:
        fields = [f for f in DEVICE_FIELDS if f != "id" and f in data]
        sets = [f"{f}=?" for f in fields] + ["secrets=?", "updated_at=?"]
        vals = [data[f] for f in fields] + [secrets_blob, now_iso(), device_id]
        with self._cursor() as c:
            c.execute(f"UPDATE devices SET {','.join(sets)} WHERE id=?", vals)

    def set_host_key(self, device_id: str, host_key: str | None) -> None:
        with self._cursor() as c:
            # updated_at is deliberately unchanged: pinning a key must not invalidate open sessions
            c.execute("UPDATE devices SET host_key=? WHERE id=?", (host_key, device_id))

    def set_tls_pin(self, device_id: str, endpoint: str, fingerprint: str) -> tuple[str, bool]:
        """Pin `fingerprint` for the device's `endpoint` unless one is already pinned. Returns the pinned
        fingerprint and whether it is new. updated_at is unchanged, as for SSH host keys."""
        from .tls import format_pins, parse_pins

        with self._cursor() as c:  # holds the connection lock: read and write together
            row = c.execute("SELECT tls_pins FROM devices WHERE id=?", (device_id,)).fetchone()
            pins = parse_pins(row["tls_pins"] if row else None)
            if endpoint in pins:
                return pins[endpoint], False
            pins[endpoint] = fingerprint
            c.execute("UPDATE devices SET tls_pins=? WHERE id=?", (format_pins(pins), device_id))
            return fingerprint, True

    def delete_device(self, device_id: str) -> None:
        with self._cursor() as c:
            c.execute("DELETE FROM devices WHERE id=?", (device_id,))

    # --- audit ------------------------------------------------------------
    def audit(self, *, actor: str, action: str, success: bool, device_id: str | None = None,
              detail: str | None = None, duration_ms: int | None = None, error: str | None = None) -> None:
        with self._cursor() as c:
            c.execute(
                "INSERT INTO audit_log(ts, actor, action, device_id, detail, success, duration_ms, error)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (now_iso(), actor, action, device_id, detail, int(success), duration_ms, error),
            )

    # --- session transcripts ------------------------------------------------------------------
    def save_transcript(self, owner: str, device_id: str, mode: str, opened_at: str, text: str) -> int:
        with self._cursor() as c:
            cur = c.execute(
                "INSERT INTO session_transcripts(owner, device_id, mode, opened_at, closed_at, transcript)"
                " VALUES (?,?,?,?,?,?)", (owner, device_id, mode, opened_at, now_iso(), text))
            return cur.lastrowid

    def list_transcripts(self, owner: str, device_id: str, limit: int = 5) -> list[dict]:
        with self._cursor() as c:
            rows = c.execute("SELECT * FROM session_transcripts WHERE owner=? AND device_id=?"
                             " ORDER BY id DESC LIMIT ?", (owner, device_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def get_transcript(self, transcript_id: int) -> dict | None:
        with self._cursor() as c:
            row = c.execute("SELECT * FROM session_transcripts WHERE id=?", (transcript_id,)).fetchone()
        return dict(row) if row else None

    def list_audit(self, limit: int = 200, offset: int = 0) -> list[dict]:
        with self._cursor() as c:
            rows = c.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        return [dict(r) for r in rows]


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)
