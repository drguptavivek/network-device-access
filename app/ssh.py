"""SSH command execution: Netmiko for network operating systems, Paramiko for everything else.

Host keys are pinned automatically on the first successful connection (trust on first use)
and checked on every later connection. Clearing the key in the admin UI re-pins it.
"""

from __future__ import annotations

import base64
import io
import os
import socket
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import paramiko

from .devices import scrub_output


@dataclass
class ExecResult:
    success: bool
    output: str
    error: str | None = None
    error_type: str | None = None
    exit_code: int | None = None
    truncated: bool = False


class ConnectionRegistry:
    """Tracks open connections so Lock can close them."""

    def __init__(self):
        self._items: set = set()
        self._lock = threading.Lock()

    def add(self, conn) -> None:
        with self._lock:
            self._items.add(conn)

    def discard(self, conn) -> None:
        with self._lock:
            self._items.discard(conn)

    def close_all(self) -> None:
        with self._lock:
            items, self._items = list(self._items), set()
        for conn in items:
            try:
                (getattr(conn, "disconnect", None) or conn.close)()
            except Exception:  # noqa: BLE001
                pass


def _known_host_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def _key_line(key: paramiko.PKey) -> str:
    return f"{key.get_name()} {key.get_base64()}"


def _load_pkey(secrets: dict) -> paramiko.PKey | None:
    text = secrets.get("private_key")
    if not text:
        return None
    passphrase = secrets.get("key_passphrase")
    last_error: Exception | None = None
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase)
        except (paramiko.SSHException, ValueError) as exc:
            last_error = exc
    raise ValueError(f"Unsupported or undecryptable private key ({last_error})")


def _classify(exc: Exception) -> str:
    if isinstance(exc, paramiko.BadHostKeyException):
        return "host_key_mismatch"
    if isinstance(exc, paramiko.AuthenticationException) or "Authentication" in type(exc).__name__:
        return "auth_failed"
    if isinstance(exc, (socket.timeout, TimeoutError)) or "Timeout" in type(exc).__name__:
        return "timeout"
    if isinstance(exc, (OSError, paramiko.SSHException)):
        return "connection_error"
    return "error"


class SSHExecutor:
    def __init__(self, data_dir: Path, max_output_bytes: int, registry: ConnectionRegistry,
                 pin_host_key: Callable[[str, str], None]):
        self.tmp_dir = data_dir / "tmp"
        self.tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.max_bytes = max_output_bytes
        self.registry = registry
        self.pin_host_key = pin_host_key  # (device_id, "ssh-ed25519 AAAA...") -> None

    # --- public ------------------------------------------------------------
    def execute(self, device: dict, secrets: dict, command: str, timeout: int) -> ExecResult:
        try:
            if device.get("platform"):
                result = self._netmiko(device, secrets, command, timeout)
            else:
                result = self._paramiko(device, secrets, command, timeout)
        except Exception as exc:  # noqa: BLE001 - convert every failure into a structured result
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc))
        result.output = scrub_output(result.output, secrets)
        return result

    def test(self, device: dict, secrets: dict, timeout: int = 15) -> ExecResult:
        """Connect and authenticate without running a command."""
        try:
            if device.get("platform"):
                conn = self._netmiko_connect(device, secrets, timeout)
                prompt = conn.find_prompt()
                conn.disconnect()
                return ExecResult(True, f"Connected; prompt {prompt!r}")
            self._paramiko_connect(device, secrets, timeout).close()
            return ExecResult(True, "Connected and authenticated")
        except Exception as exc:  # noqa: BLE001
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc))

    # --- paramiko ------------------------------------------------------------
    def _paramiko_connect(self, device: dict, secrets: dict, timeout: int) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        if device.get("host_key"):
            keytype, b64 = device["host_key"].split()[:2]
            client.get_host_keys().add(_known_host_name(device["host"], device["port"]), keytype,
                                       paramiko.PKey.from_type_string(keytype, base64.b64decode(b64)))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # pinned below once authenticated
        client.connect(
            device["host"], port=device["port"], username=device.get("username"),
            password=secrets.get("password"), pkey=_load_pkey(secrets),
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
            allow_agent=False, look_for_keys=False,
        )
        if not device.get("host_key"):
            self.pin_host_key(device["id"], _key_line(client.get_transport().get_remote_server_key()))
        return client

    def _paramiko(self, device: dict, secrets: dict, command: str, timeout: int) -> ExecResult:
        client = self._paramiko_connect(device, secrets, min(timeout, 30))
        self.registry.add(client)
        try:
            chan = client.get_transport().open_session(timeout=timeout)
            chan.settimeout(1.0)
            chan.exec_command(command)
            out, err = bytearray(), bytearray()
            truncated = False
            deadline = time.monotonic() + timeout
            while True:
                if time.monotonic() > deadline:
                    chan.close()
                    return ExecResult(False, out.decode(errors="replace"), f"Command timed out after {timeout}s",
                                      "timeout", truncated=truncated)
                progressed = False
                for ready, recv, buf in ((chan.recv_ready, chan.recv, out),
                                         (chan.recv_stderr_ready, chan.recv_stderr, err)):
                    while ready():
                        data = recv(65536)
                        progressed = True
                        if len(out) + len(err) < self.max_bytes:
                            buf += data
                        else:
                            truncated = True
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if not progressed:
                    time.sleep(0.05)
            exit_code = chan.recv_exit_status()
            output = bytes(out[: self.max_bytes]).decode(errors="replace")
            error = bytes(err).decode(errors="replace") or None
            return ExecResult(exit_code == 0, output, error, None if exit_code == 0 else "nonzero_exit",
                              exit_code=exit_code, truncated=truncated)
        finally:
            self.registry.discard(client)
            client.close()

    # --- netmiko -------------------------------------------------------------
    def _netmiko_connect(self, device: dict, secrets: dict, timeout: int):
        from netmiko import ConnectHandler  # imported lazily: slow import

        kwargs = dict(
            device_type=device["platform"], host=device["host"], port=device["port"],
            username=device.get("username") or "", password=secrets.get("password") or "",
            secret=secrets.get("enable_password") or "", pkey=_load_pkey(secrets),
            use_keys=bool(secrets.get("private_key")), allow_agent=False, system_host_keys=False,
            conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
        )
        if not device.get("host_key"):
            conn = ConnectHandler(**kwargs, ssh_strict=False)
            key = conn.remote_conn_pre.get_transport().get_remote_server_key()
            self.pin_host_key(device["id"], _key_line(key))
            return conn
        fd, known_hosts = tempfile.mkstemp(dir=self.tmp_dir, prefix="kh-")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(f"{_known_host_name(device['host'], device['port'])} {device['host_key']}\n")
            return ConnectHandler(**kwargs, ssh_strict=True, alt_host_keys=True, alt_key_file=known_hosts)
        finally:
            os.unlink(known_hosts)

    def _netmiko(self, device: dict, secrets: dict, command: str, timeout: int) -> ExecResult:
        conn = self._netmiko_connect(device, secrets, min(timeout, 30))
        self.registry.add(conn)
        try:
            if device.get("use_enable") and secrets.get("enable_password"):
                conn.enable()
            output = conn.send_command(command, read_timeout=timeout)
            truncated = len(output.encode()) > self.max_bytes
            if truncated:
                output = output.encode()[: self.max_bytes].decode(errors="ignore")
            return ExecResult(True, output, truncated=truncated)
        finally:
            self.registry.discard(conn)
            conn.disconnect()
