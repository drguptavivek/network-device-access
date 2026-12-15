"""SSH command execution: Netmiko for network operating systems and interactive shells,
Paramiko for one-shot commands on servers.

Connections are kept open and reused, per agent token and device, so consecutive /execute
calls run in the same logged-in session: faster, and CLI state (contexts, `cd`, answered
prompts) carries over. Idle sessions close automatically; locking closes all of them.

Host keys are pinned automatically on the first successful connection (trust on first use)
and checked on every later connection. Clearing the key in the admin UI re-pins it.
"""

from __future__ import annotations

import base64
import io
import os
import re
import secrets as _secrets
import socket
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

import paramiko

from .devices import scrub_output

# Shell sessions get a prompt with a random part, so no command or output can imitate it.
SHELL_SETUP = ("export PS1='gw-{tag}$ ' PROMPT_COMMAND='' PAGER=cat SYSTEMD_PAGER=cat GIT_PAGER=cat; "
               "set +H 2>/dev/null")  # +H: `!` in a command is not history expansion
BREAK_KEYS = ("\x03", "\x1e")  # Ctrl-C; Ctrl-^ (Cisco's break sequence)
# A network CLI's own rejection of a command (Cisco IOS/NX-OS, Aruba AOS-CX and similar).
CLI_ERROR = re.compile(r"^\s*% ?(Invalid|Incomplete|Ambiguous|Unknown|Unrecognized|Command incomplete|Bad |Error)",
                       re.MULTILINE)


def _prompt_pattern(conn) -> str:
    """The device's prompt in any mode (`sw01>`, `sw01#`, `sw01(config)#`, `gw-1a2b3c$`), only at the end
    of what has been read, so the hostname inside output (`hostname sw01`) cannot end the read early,
    and a command that changes the prompt (`enable`, `exit`) does not hang."""
    return re.escape(conn.base_prompt) + r"[^\n]{0,40}?[>#$%\]]\s*$"
SHELL_DRIVER = {"linux": "linux", "esxi": "linux", "proxmox": "linux", "vcenter": "linux"}  # else "generic"

# `expect` patterns come from agents. Python's regex engine backtracks and holds the GIL, so a pattern
# like `(a+)+$` (or even `.*x` on megabytes of output) can freeze the whole gateway. Patterns are
# therefore limited to a subset without nested repeats or back-references, and matched only against
# the end of the output, where a prompt is.
EXPECT_TAIL = 512
EXPECT_MAX_UNBOUNDED = 2


def compile_expect(pattern: str) -> re.Pattern:
    """Compile an agent's `expect` pattern, or raise ValueError if it is outside the safe subset."""
    from re import _constants as c, _parser as sre  # noqa: PLC0415 - stdlib internals, stable since 3.11

    try:
        compiled = re.compile(pattern)
        parsed = sre.parse(pattern)
    except re.error as exc:
        raise ValueError(f"expect is not a valid regular expression: {exc}") from exc
    single = {c.LITERAL, c.NOT_LITERAL, c.IN, c.ANY}
    unbounded = 0

    def walk(items) -> None:
        nonlocal unbounded
        for op, av in items:
            if op in single or op is c.AT:
                continue
            if op is c.SUBPATTERN:
                walk(av[-1])
            elif op is c.BRANCH:
                for alt in av[1]:
                    walk(alt)
            elif op in (c.MAX_REPEAT, c.MIN_REPEAT):
                lo, hi, body = av
                if hi == c.MAXREPEAT:
                    unbounded += 1
                elif hi > 100:
                    raise ValueError("expect: repeat counts above 100 are not supported")
                if len(body) == 1 and body[0][0] in single:
                    continue
                if hi <= 1:  # an optional group: `(yes|no)?`
                    walk(body)
                    continue
                raise ValueError("expect: a repeated group (like `(ab)+`) is not supported; "
                                 "repeat single characters or classes only")
            else:
                raise ValueError("expect: look-arounds, back-references and atomic groups are not supported")

    walk(parsed)
    if unbounded > EXPECT_MAX_UNBOUNDED:
        raise ValueError(f"expect: at most {EXPECT_MAX_UNBOUNDED} unbounded repeats (`*`, `+`, `{{n,}}`)")
    return compiled


@dataclass
class ExecResult:
    success: bool
    output: str
    error: str | None = None
    error_type: str | None = None
    exit_code: int | None = None
    truncated: bool = False
    mode: str | None = None  # "exec" (one-shot channel), "cli" (network CLI) or "shell"
    session_reused: bool = False


# --- session pool ---------------------------------------------------------------------------

class Transcript(io.BufferedIOBase):
    """Size-capped in-memory record of a session as the terminal shows it (Netmiko's session_log
    writes channel reads here, including echoed commands and prompts). Keeps the most recent bytes."""

    def __init__(self, limit: int = 1_048_576):
        super().__init__()
        self.limit = limit
        self._buf = bytearray()
        self.trimmed = False
        self.total = 0  # bytes ever written: a position for live viewers to follow
        self._lock = threading.Lock()

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        chunk = bytes(data) if isinstance(data, (bytes, bytearray)) else str(data).encode()
        with self._lock:
            self._buf += chunk
            self.total += len(chunk)
            if len(self._buf) > self.limit:
                del self._buf[: len(self._buf) - self.limit]
                self.trimmed = True
        return len(data)

    def read_from(self, position: int) -> tuple[bytes, int]:
        """Bytes written since `position` (a previous `total`), and the new position."""
        with self._lock:
            start = max(0, len(self._buf) - (self.total - position))
            return bytes(self._buf[start:]), self.total

    def raw_text(self) -> str:
        """Exactly what was recorded (kept as evidence)."""
        body = bytes(self._buf).decode(errors="replace")
        return ("[... earlier output trimmed ...]\n" + body) if self.trimmed else body

    def text(self) -> str:
        """Display form: as a person at the terminal would have seen it."""
        return tidy(self.raw_text())


_ANSI = re.compile(r"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[()][0-9A-B]|[=>78])")
_PROMPT_ONLY = re.compile(r"^\S.{0,62}[$#>%]\s?$")


def tidy(text: str) -> str:
    """Remove artefacts of automation that a person at the terminal would not see: Netmiko's
    keep-alive NUL (shown as ^@), the blank line it leaves after each prompt, and the bare
    prompts produced when it presses Enter to detect the prompt."""
    text = _ANSI.sub("", text).replace("\x07", "")  # colours and cursor control from full-screen use
    lines = text.replace("\r\n", "\n").replace("\r", "").replace("\x00", "").replace("^@", "").split("\n")
    prompts = {ln.rstrip() for ln in lines if _PROMPT_ONLY.match(ln)}
    starts_with_prompt = lambda ln: any(ln.startswith(p) for p in prompts)  # noqa: E731
    out: list[str] = []
    skipping_blanks = False
    for i, line in enumerate(lines):
        if line == "" and (skipping_blanks or (out and starts_with_prompt(out[-1]))):
            continue  # blank line Netmiko leaves after a prompt or echoed command
        skipping_blanks = False
        if line.rstrip() in prompts:
            nxt = next((ln for ln in lines[i + 1:] if ln != ""), "")
            if nxt.startswith(line.rstrip()):
                skipping_blanks = True
                continue  # bare prompt from an Enter-probe, immediately followed by the real one
        out.append(line)
    return "\n".join(out)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class _Session:
    conn: object
    mode: str
    device_version: str | None
    transcript: Transcript = field(default_factory=Transcript)
    opened_at: str = field(default_factory=_now)
    last_used: float = field(default_factory=time.monotonic)
    lock: threading.Lock = field(default_factory=threading.Lock)
    at_custom_prompt: bool = False  # last command stopped at an `expect` prompt awaiting an answer
    sid: str = field(default_factory=lambda: _secrets.token_hex(6))  # handle for the admin console
    human_secrets: list[str] = field(default_factory=list)  # hidden input typed by the administrator
    human_control: bool = False  # an administrator took over in the browser terminal; agents must wait
    agent_attached: bool = False  # the owning agent's own terminal (cgw term) is attached
    takeover_requested: bool = False  # an administrator clicked Take over: an attached agent must let go


    def close(self) -> None:
        try:
            (getattr(self.conn, "disconnect", None) or self.conn.close)()
        except Exception:  # noqa: BLE001
            pass


class HumanInControl(Exception):
    pass


class SessionPool:
    """Open SSH connections keyed by (owner, device_id, mode). Owner is the agent token id."""

    def __init__(self, idle_seconds: int = 300, max_sessions: int = 20,
                 on_close: Callable[[tuple, "_Session"], None] | None = None,
                 transcript_bytes: int = 262_144):
        self.on_close = on_close  # e.g. persist the transcript
        self.idle_seconds = idle_seconds
        self.max_sessions = max_sessions
        self.transcript_bytes = transcript_bytes  # in-memory cap per session
        self._sessions: dict[tuple, _Session] = {}
        self._lock = threading.Lock()
        self._key_locks: dict[tuple, threading.Lock] = {}  # one caller at a time opens/replaces a key's session
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _key_lock(self, key: tuple) -> threading.Lock:
        with self._lock:
            return self._key_locks.setdefault(key, threading.Lock())

    @staticmethod
    def _take(session: _Session) -> None:
        """Wait for a session's lock, unless an administrator holds the session."""
        if session.human_control:
            raise HumanInControl()
        session.lock.acquire()
        if session.human_control:  # taken over while we waited
            session.lock.release()
            raise HumanInControl()

    def acquire(self, key: tuple, device: dict, connect: Callable[[Transcript], object],
                alive: Callable[[object], bool], mode: str, reset: bool = False) -> tuple[_Session, bool]:
        """Return (session, reused) with the session's lock held; caller must call release().
        `reset`: close the existing session first (once whoever is using it has finished)."""
        with self._key_lock(key):  # two simultaneous first calls must not each open (and close) one
            with self._lock:
                session = self._sessions.get(key)
            if session is not None:
                self._take(session)  # a session in use is never closed under its user
                stale = session.device_version != device.get("updated_at")  # credentials or host may have changed
                if not reset and not stale and alive(session.conn):
                    session.last_used = time.monotonic()
                    return session, True
                self._remove(key, session)
                session.lock.release()
            with self._lock:
                evicted = self._evict_one() if len(self._sessions) >= self.max_sessions else None
            if evicted is not None:
                self._close(*evicted)
            transcript = Transcript(self.transcript_bytes)
            transcript.write(f"### {_now()} session opened: {device['id']} ({device['host']}:{device['port']}), "
                             f"mode {mode}\n".encode())
            session = _Session(connect(transcript), mode, device.get("updated_at"), transcript)
            session.lock.acquire()
            with self._lock:
                self._sessions[key] = session
            return session, False

    def _remove(self, key: tuple, session: _Session) -> None:
        """Close `session` if it is still the one registered under `key`."""
        with self._lock:
            if self._sessions.get(key) is session:
                del self._sessions[key]
            else:
                session = None
        if session is not None:
            self._close(key, session)

    @staticmethod
    def release(session: _Session) -> None:
        session.last_used = time.monotonic()
        session.lock.release()

    def _evict_one(self):
        idle = [(s.last_used, k) for k, s in self._sessions.items() if not s.lock.locked()]
        if idle:
            k = min(idle)[1]
            return k, self._sessions.pop(k)
        return None

    def _close(self, key: tuple, session: _Session) -> None:
        session.close()
        if self.on_close:
            try:
                session.transcript.write(f"\n### {_now()} session closed\n".encode())
                self.on_close(key, session)
            except Exception:  # noqa: BLE001 - closing must not fail
                pass

    def drop(self, key: tuple) -> None:
        with self._lock:
            session = self._sessions.pop(key, None)
        if session:
            self._close(key, session)

    def drop_where(self, predicate: Callable[[tuple], bool]) -> None:
        with self._lock:
            keys = [k for k in self._sessions if predicate(k)]
            sessions = [(k, self._sessions.pop(k)) for k in keys]
        for k, s in sessions:
            self._close(k, s)

    def close_all(self) -> None:
        self.drop_where(lambda _k: True)

    def sweep(self, valid_owners: Callable[[], set[str]] | None = None) -> None:
        now = time.monotonic()
        owners = valid_owners() if valid_owners else None
        self.drop_where(lambda k: (not self._sessions[k].lock.locked()
                                   and (now - self._sessions[k].last_used > self.idle_seconds
                                        or (owners is not None and k[0] not in owners))))

    def keys(self) -> list[tuple]:
        with self._lock:
            return list(self._sessions)

    def all(self) -> list[tuple[tuple, _Session]]:
        with self._lock:
            return list(self._sessions.items())

    def find(self, sid: str) -> tuple[tuple, _Session] | None:
        with self._lock:
            return next(((k, s) for k, s in self._sessions.items() if s.sid == sid), None)

    def sessions_for(self, owner: str, device_id: str) -> list[tuple[tuple, _Session]]:
        with self._lock:
            return [(k, s) for k, s in self._sessions.items() if k[0] == owner and k[1] == device_id]

    def start(self, valid_owners: Callable[[], set[str]], interval: float = 15) -> None:
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.sweep(valid_owners)
                except Exception:  # noqa: BLE001
                    pass
        self._thread = threading.Thread(target=loop, name="ssh-session-sweeper", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.close_all()


# --- helpers --------------------------------------------------------------------------------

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
    from .tls import is_mismatch

    if is_mismatch(exc):
        return "certificate_mismatch"
    if isinstance(exc, paramiko.BadHostKeyException):
        return "host_key_mismatch"
    if isinstance(exc, paramiko.AuthenticationException) or "Authentication" in type(exc).__name__:
        return "auth_failed"
    if isinstance(exc, (socket.timeout, TimeoutError)) or "Timeout" in type(exc).__name__:
        return "timeout"
    if isinstance(exc, (OSError, paramiko.SSHException)):
        return "connection_error"
    return "error"


def _human_in_control(mode: str) -> ExecResult:
    return ExecResult(False, "", "An administrator has taken control of this session in the browser terminal; "
                      "wait and retry, or ask the user to hand it back", "human_in_control", mode=mode)


def _paramiko_alive(client) -> bool:
    transport = client.get_transport()
    return bool(transport and transport.is_active())


def _netmiko_alive(conn) -> bool:
    try:
        return bool(conn.is_alive())
    except Exception:  # noqa: BLE001
        return False


# --- executor -------------------------------------------------------------------------------

class SSHExecutor:
    def __init__(self, data_dir: Path, max_output_bytes: int, pool: SessionPool,
                 pin_host_key: Callable[[str, str], None]):
        self.tmp_dir = data_dir / "tmp"
        self.tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.max_bytes = max_output_bytes
        self.pool = pool
        self.pin_host_key = pin_host_key  # (device_id, "ssh-ed25519 AAAA...") -> None

    def execute(self, device: dict, secrets: dict, command: str, timeout: int, *, owner: str,
                shell: bool = False, expect: str | None = None, reset: bool = False) -> ExecResult:
        """Run one command in the (owner, device) session, opening it if needed."""
        if device.get("platform"):
            mode, driver = "cli", device["platform"]
        elif shell or expect:
            mode, driver = "shell", SHELL_DRIVER.get(device["device_type"], "generic")
        else:
            mode, driver = "exec", None
        key = (owner, device["id"], mode)
        current = dict(self.pool.all()).get(key)
        if current is not None and current.human_control:
            return _human_in_control(mode)
        if current is not None and current.agent_attached:
            return ExecResult(False, "", "Your terminal (cgw term) is attached to this session; detach it first, "
                              "or use the terminal", "terminal_attached", mode=mode)
        if mode == "exec":
            connect = lambda t: self._paramiko_connect(device, secrets, min(timeout, 30))  # noqa: E731
            alive = _paramiko_alive
        else:
            connect = lambda t: self._netmiko_connect(device, secrets, min(timeout, 30), driver, t)  # noqa: E731
            alive = _netmiko_alive
        try:
            session, reused = self.pool.acquire(key, device, connect, alive, mode, reset=reset)
        except HumanInControl:
            return _human_in_control(mode)
        except Exception as exc:  # noqa: BLE001 - connection/login failure
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc),
                              mode=mode)
        try:
            if mode == "exec":
                result = self._exec(session.conn, command, timeout)
                # Exec channels have no terminal; record what a terminal would have shown.
                exit_note = f"[exit {result.exit_code}]\n" if result.exit_code is not None else ""
                session.transcript.write(f"$ {command}\n{result.output}{result.error or ''}{exit_note}".encode())
            else:
                start = session.transcript.total
                try:
                    result = self._send(session, command, timeout, expect)
                except Exception as exc:  # noqa: BLE001
                    if _classify(exc) != "timeout" or not self._interrupt(session):
                        raise
                    # Stuck (a program waiting for input, an unclosed quote, a long ping): interrupted with
                    # Ctrl-C and back at the prompt, so the session and its state are kept.
                    seen, _ = session.transcript.read_from(start)
                    result = ExecResult(False, tidy(seen.decode(errors="replace")).strip(),
                                        f"No prompt within {timeout}s, so the command was interrupted with Ctrl-C. "
                                        "The session is kept (working directory, variables). Output so far is "
                                        "shown, as a terminal would show it.", "timeout")
        except Exception as exc:  # noqa: BLE001 - session is suspect: discard it
            session.transcript.write(f"\n### error: {type(exc).__name__}\n".encode())
            self.pool.release(session)
            self.pool._remove(key, session)
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc),
                              mode=mode, session_reused=reused)
        self.pool.release(session)
        result.output = scrub_output(result.output, secrets)
        if result.error:
            result.error = scrub_output(result.error, secrets)  # stderr: `cmd 1>&2` must not reveal a secret
        result.mode, result.session_reused = mode, reused
        return result

    def terminal_session(self, device: dict, secrets: dict, owner: str = "admin") -> _Session:
        """Open (or reuse) an interactive session for a terminal: the network CLI, or a shell on servers.
        For an agent it is the same session `/execute` uses (with `shell: true` on servers).
        Raises HumanInControl if an administrator holds it."""
        mode, driver = ("cli", device["platform"]) if device.get("platform") else (
            "shell", SHELL_DRIVER.get(device["device_type"], "generic"))
        fixed_prompt = owner != "admin"  # agents keep the fixed prompt /execute relies on
        current = dict(self.pool.all()).get((owner, device["id"], mode))
        if current is not None and current.human_control:
            raise HumanInControl()
        if current is not None and (current.agent_attached or current.lock.locked()):
            return current  # in use right now; the caller only needs it (and waits for its lock itself)
        session, _ = self.pool.acquire(
            (owner, device["id"], mode), device,
            lambda t: self._netmiko_connect(device, secrets, 30, driver, t, fixed_prompt=fixed_prompt),
            _netmiko_alive, mode)
        self.pool.release(session)
        return session

    def test(self, device: dict, secrets: dict, timeout: int = 15) -> ExecResult:
        """Connect and authenticate without running a command (no pooling)."""
        try:
            if device.get("platform"):
                conn = self._netmiko_connect(device, secrets, timeout, device["platform"])
                try:
                    prompt = conn.find_prompt()
                finally:
                    conn.disconnect()
                return ExecResult(True, f"Connected; prompt {prompt!r}")
            self._paramiko_connect(device, secrets, timeout).close()
            return ExecResult(True, "Connected and authenticated")
        except Exception as exc:  # noqa: BLE001
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc))

    def human_input(self, session: _Session, line: str, hidden: bool, wait: float = 15) -> None:
        """Type one line into a live CLI/shell session on behalf of the administrator, e.g. a
        password the agent must never see. Hidden input is masked in every transcript view."""
        if session.mode == "exec":
            raise ValueError("This session has no terminal (exec mode); nothing can be typed into it")
        if not session.lock.acquire(timeout=10):
            raise TimeoutError("The agent is running a command in this session; try again in a moment")
        try:
            if hidden and line:
                session.human_secrets.append(line)
            conn = session.conn
            conn.write_channel(line + conn.RETURN)
            output = conn.read_channel_timing(last_read=1.5, read_timeout=wait)  # recorded by session_log
            # Still at a question (another prompt), or back at the normal prompt?
            tail = output.rstrip().splitlines()[-1] if output.strip() else ""
            session.at_custom_prompt = not tail.startswith(conn.base_prompt)
            session.last_used = time.monotonic()
        finally:
            session.lock.release()

    # --- paramiko: one-shot exec channels on a reused connection -----------------------------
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

    def _exec(self, client: paramiko.SSHClient, command: str, timeout: int) -> ExecResult:
        chan = client.get_transport().open_session(timeout=timeout)
        chan.settimeout(1.0)
        chan.exec_command(command)
        out, err = bytearray(), bytearray()
        truncated = False
        deadline = time.monotonic() + timeout
        try:
            while True:
                if time.monotonic() > deadline:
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
        finally:
            chan.close()
        output = bytes(out[: self.max_bytes]).decode(errors="replace")
        error = bytes(err).decode(errors="replace") or None
        return ExecResult(exit_code == 0, output, error, None if exit_code == 0 else "nonzero_exit",
                          exit_code=exit_code, truncated=truncated)

    # --- netmiko: persistent CLI / shell sessions ------------------------------------------------
    def _netmiko_connect(self, device: dict, secrets: dict, timeout: int, driver: str,
                         transcript: Transcript | None = None, fixed_prompt: bool = True):
        from netmiko import ConnectHandler  # imported lazily: slow import

        kwargs = dict(
            device_type=driver, host=device["host"], port=device["port"],
            username=device.get("username") or "", password=secrets.get("password") or "",
            secret=secrets.get("enable_password") or "", pkey=_load_pkey(secrets),
            use_keys=bool(secrets.get("private_key")), allow_agent=False, system_host_keys=False,
            conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
        )
        if transcript is not None:
            kwargs["session_log"] = transcript  # what the device sends: banner, prompts, echo, output
        if not device.get("host_key"):
            conn = ConnectHandler(**kwargs, ssh_strict=False)
            key = conn.remote_conn_pre.get_transport().get_remote_server_key()
            self.pin_host_key(device["id"], _key_line(key))
        else:
            fd, known_hosts = tempfile.mkstemp(dir=self.tmp_dir, prefix="kh-")
            try:
                with os.fdopen(fd, "w") as fh:
                    fh.write(f"{_known_host_name(device['host'], device['port'])} {device['host_key']}\n")
                conn = ConnectHandler(**kwargs, ssh_strict=True, alt_host_keys=True, alt_key_file=known_hosts)
            finally:
                os.unlink(known_hosts)
        try:
            if device.get("use_enable") and secrets.get("enable_password"):
                conn.enable()
            if driver == "linux" and fixed_prompt:
                # A fixed prompt, so `cd` (which changes the default bash prompt) cannot confuse prompt detection.
                conn.send_command_timing(SHELL_SETUP.format(tag=_secrets.token_hex(3)), strip_prompt=False)
                conn.set_base_prompt()
        except BaseException:
            conn.disconnect()  # logged in already: don't leave the device's login line (VTY) occupied
            raise
        return conn

    @staticmethod
    def _interrupt(session: _Session) -> bool:
        """Press Ctrl-C (then Ctrl-^) and wait for the session's prompt. True if it came back."""
        conn = session.conn
        prompt = _prompt_pattern(conn)
        for key in BREAK_KEYS:
            try:
                conn.write_channel(key)
                conn.read_until_pattern(pattern=prompt, read_timeout=3)
                time.sleep(0.2)
                conn.read_channel()  # drain the rest of the prompt line
                session.at_custom_prompt = False
                return True
            except Exception:  # noqa: BLE001
                continue
        return False

    def _send_expect(self, conn, command: str, pattern: re.Pattern, timeout: int) -> str:
        """Send a command and read until `pattern` matches the end of the output (not Netmiko's
        send_command, which searches all of the output with the pattern on every read)."""
        conn.write_channel(command.rstrip() + conn.RETURN)
        buf, deadline = "", time.monotonic() + timeout
        while True:
            data = conn.read_channel().replace("\x00", "")  # Netmiko's keep-alive NUL
            if data:
                buf += data
                if len(buf) > 2 * self.max_bytes:
                    buf = buf[-self.max_bytes:]
                echo = buf.find(command.strip()) if command.strip() else -1
                after = buf[echo + len(command.strip()):] if echo >= 0 else buf  # not the echoed command
                if pattern.search(after[-EXPECT_TAIL:]):
                    break
            elif time.monotonic() > deadline:
                from netmiko.exceptions import ReadTimeout
                raise ReadTimeout(f"Pattern not detected: {pattern.pattern!r} within {timeout}s")
            else:
                time.sleep(0.05)
        sanitize = getattr(conn, "_sanitize_output", None)
        if sanitize is not None:  # strip the echoed command, as send_command does
            return sanitize(buf, strip_command=True, command_string=command.rstrip() + conn.RETURN,
                            strip_prompt=False)
        return buf

    def _send(self, session: _Session, command: str, timeout: int, expect: str | None) -> ExecResult:
        conn = session.conn
        # Answering a pending prompt: don't let Netmiko probe the prompt first (it would send an
        # Enter, which the waiting program would take as an empty answer).
        kwargs = {"auto_find_prompt": False} if session.at_custom_prompt else {}
        if expect:
            # Stop at a custom prompt (e.g. "[y/n]" or "Password:"); the next call can answer it.
            output = self._send_expect(conn, command, compile_expect(expect), timeout)
        else:
            output = conn.send_command(command, expect_string=_prompt_pattern(conn), read_timeout=timeout, **kwargs)
        session.at_custom_prompt = bool(expect)
        truncated = len(output.encode()) > self.max_bytes
        if truncated:
            output = output.encode()[: self.max_bytes].decode(errors="ignore")
        if session.mode == "cli" and (rejected := CLI_ERROR.search("\n".join(output.splitlines()[:5]))):
            line = output[rejected.start():].strip().splitlines()[0]
            return ExecResult(False, output, f"The device rejected the command: {line}", "cli_error",
                              truncated=truncated)
        return ExecResult(True, output, truncated=truncated)
