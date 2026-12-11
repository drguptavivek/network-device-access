"""govc (VMware's vSphere CLI) for agents, without ever giving them the credentials.

The gateway runs govc itself, with the device's URL and credentials only in govc's own environment, and
the agent's words only as an argument list (no shell). Every session is a small pseudo-terminal, a
"govc console" (`govc vc01> `), so it works with the rest of the session machinery: transcripts, the
browser terminal (watch / Take over), `cgw term` and hand-off links.

What may run (see `check`):
* Never: commands that reveal credentials or session tokens, commands that read or write files on the
  gateway's own disk, and connection/debug flags that would redirect govc or log its traffic.
* Read-only devices (the default): only commands that read (`ls`, `find`, `*.info`, `events`, ...).
* Devices with "govc: allow changes": everything else as well (power, snapshots, clone, ...). The vCenter
  account's role is then the real limit.
"""

from __future__ import annotations

import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Callable

# Commands that are refused even when changes are allowed.
BLOCKED_COMMANDS = {
    # reveal credentials, session cookies or tickets
    "env": "it prints the connection settings, including the password",
    "vm.console": "it prints a console URL with an access ticket",
    # read or write files on the gateway itself (the gateway's own disk is not the agent's to use)
    "datastore.upload": "it reads a file on the gateway", "datastore.download": "it writes a file on the gateway",
    "import.ova": "it reads a file on the gateway", "import.ovf": "it reads a file on the gateway",
    "import.vmdk": "it reads a file on the gateway", "import.spec": "it reads a file on the gateway",
    "export.ovf": "it writes files on the gateway", "library.import": "it reads a file on the gateway",
    "library.export": "it writes files on the gateway", "logs.download": "it writes files on the gateway",
    "guest.upload": "it reads a file on the gateway", "guest.download": "it writes a file on the gateway",
    "vm.snapshot.export": "it writes files on the gateway", "kms.export": "it writes a key file on the gateway",
    "object.save": "it writes files on the gateway", "extension.register": "it reads the gateway's input",
    "extension.setcert": "it writes certificate files on the gateway",
    "host.cert.install": "it reads a file on the gateway", "library.trust.create": "it reads a file on the gateway",
    "namespace.service.create": "it reads a file on the gateway",
    "namespace.service.version.create": "it reads a file on the gateway",
    "volume.relocate": "it reads and writes files on the gateway",
}
BLOCKED_PREFIXES = {"session.": "session commands print or manage login tokens"}
# Flags that would redirect govc, change how it trusts or logs in, or write its traffic to disk.
BLOCKED_FLAGS = {"u", "url", "k", "insecure", "cert", "key", "tls-ca-certs", "tls-known-hosts",
                 "persist-session", "debug", "trace", "verbose", "vim-namespace", "vim-version"}
# Flags that read a local file on particular commands.
BLOCKED_COMMAND_FLAGS = {("vm.change", "f"): "it reads a file on the gateway",
                         ("vm.customize", "script"): "it reads a file on the gateway",
                         ("object.collect", "R"): "it reads a file on the gateway"}
# Read-only: these commands, or any command whose last part is one of READ_VERBS.
READ_COMMANDS = {"about", "about.cert", "ls", "find", "tree", "events", "tasks", "logs", "version", "help"}
READ_VERBS = {"info", "ls", "collect", "sample", "tail", "ip", "tree", "find"}
COMMAND_RE = re.compile(r"^[a-z][a-z0-9._-]*$")


class Refused(ValueError):
    pass


def parse(line: str) -> list[str]:
    """A command line as typed (`govc vm.info -json "my vm"` or without `govc`) -> argument list."""
    try:
        args = shlex.split(line)
    except ValueError as exc:
        raise Refused(f"cannot parse the line: {exc}") from exc
    if args and args[0] == "govc":
        args = args[1:]
    return args


def is_read_only(command: str) -> bool:
    return command in READ_COMMANDS or command.rsplit(".", 1)[-1] in READ_VERBS


def check(args: list[str], allow_changes: bool) -> str:
    """Raise Refused unless this govc invocation may run; returns the command name."""
    if not args:
        raise Refused("no command given")
    command = args[0]
    if not COMMAND_RE.match(command):
        raise Refused("start with the govc command, e.g. `vm.info -json myvm`")
    if command in BLOCKED_COMMANDS:
        raise Refused(f"`{command}` is not available through the gateway: {BLOCKED_COMMANDS[command]}")
    for prefix, why in BLOCKED_PREFIXES.items():
        if command.startswith(prefix):
            raise Refused(f"`{command}` is not available through the gateway: {why}")
    for arg in args[1:]:
        if arg == "--":
            break
        if arg.startswith("-") and len(arg) > 1 and not re.fullmatch(r"-\d+(\.\d+)?", arg):
            name = arg.lstrip("-").split("=", 1)[0]
            if name in BLOCKED_FLAGS:
                raise Refused(f"the -{name} flag is not available through the gateway (the gateway manages the "
                              "connection)")
            if (command, name) in BLOCKED_COMMAND_FLAGS:
                raise Refused(f"`{command} -{name}` is not available: {BLOCKED_COMMAND_FLAGS[(command, name)]}")
    if not allow_changes and not is_read_only(command):
        raise Refused(f"`{command}` may change something, and this device allows read-only govc commands only "
                      "(an administrator can allow changes in the device settings)")
    return command


def govc_binary(configured: str | None = None) -> str:
    path = configured or shutil.which("govc")
    if not path or not os.access(path, os.X_OK):
        raise FileNotFoundError("govc is not installed on the gateway (set GATEWAY_GOVC_PATH or put govc on PATH)")
    return path


@dataclass
class RunResult:
    exit_code: int | None  # None: interrupted or timed out
    output: str
    truncated: bool = False
    timed_out: bool = False
    interrupted: bool = False


class Runner:
    """Runs govc for one device: credentials only in its environment, a private GOVMOMI_HOME (so the
    login session is reused between commands and removed with the session)."""

    def __init__(self, device: dict, secrets: dict, *, binary: str, verify_tls: bool, max_bytes: int):
        if not device.get("username") or not secrets.get("password"):
            raise ValueError("Missing credentials for govc: username and password")
        self.binary, self.max_bytes = binary, max_bytes
        self.home = tempfile.mkdtemp(prefix="govc-")  # 0700
        self.env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": self.home, "GOVMOMI_HOME": self.home,
            "GOVC_URL": device["base_url"], "GOVC_USERNAME": device["username"],
            "GOVC_PASSWORD": secrets["password"], "GOVC_INSECURE": "false" if verify_tls else "true",
            "GOVC_PERSIST_SESSION": "true", "TERM": "dumb", "LANG": "C.UTF-8",
        }
        self.proc: subprocess.Popen | None = None
        self._cancelled = False

    def run(self, args: list[str], timeout: float, on_output: Callable[[bytes], None] | None = None) -> RunResult:
        proc = subprocess.Popen([self.binary, *args], env=self.env, cwd=self.home, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        self.proc, self._cancelled = proc, False
        out, truncated, timed_out = bytearray(), False, False
        deadline = time.monotonic() + timeout
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select([proc.stdout], [], [], min(left, 0.2))
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                if on_output:
                    on_output(chunk)
                room = self.max_bytes - len(out)
                if room > 0:
                    out += chunk[:room]
                truncated = truncated or len(chunk) > room
        finally:
            if proc.poll() is None:
                self._kill(proc)
            proc.wait()
            proc.stdout.close()
            self.proc = None
        interrupted = self._cancelled and not timed_out
        code = None if (timed_out or interrupted) else proc.returncode
        return RunResult(code, out.decode(errors="replace"), truncated, timed_out, interrupted)

    def cancel(self) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None:
            self._cancelled = True
            self._kill(proc)

    @staticmethod
    def _kill(proc: subprocess.Popen) -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def close(self) -> None:
        self.cancel()
        shutil.rmtree(self.home, ignore_errors=True)


HELP = """govc console. Type govc commands without `govc`, e.g.
  about | ls / | find / -type m | vm.info -json VM | host.info -json HOST | events -n 20 | tasks
  datastore.info | metric.sample -n 6 HOST cpu.usage.average | tags.ls | library.ls
Ctrl-C stops a running command; Ctrl-U clears the line. Connection, debug and local-file commands and
flags are not available. {changes}
"""


class Console:
    """A pseudo-terminal running govc commands. It writes everything a terminal would show (echo,
    output, prompts) straight into the session transcript, which every terminal view follows; it also
    provides the small channel interface (`remote_conn`) the terminal relay and admin input use."""

    RETURN = "\r"

    def __init__(self, device: dict, runner: Runner, transcript, *, allow_changes: bool, max_timeout: int,
                 audit: Callable[[list[str], RunResult | None, str | None], None]):
        self.device_id, self.runner, self.transcript = device["id"], runner, transcript
        self.allow_changes, self.max_timeout, self.audit = allow_changes, max_timeout, audit
        self.base_prompt = f"govc {self.device_id}>"
        self.remote_conn = self  # the "channel" the terminal relay talks to
        self.closed = False
        self._line, self._esc, self._last = "", "", ""
        self._busy = threading.Lock()
        changes = "Changes are allowed on this device." if allow_changes else "This device is read-only."
        self._write(f"govc console for {self.device_id} ({device['base_url']}). {changes} Type `help`.\r\n")
        self._prompt()

    # --- output -----------------------------------------------------------------------------
    def _write(self, text: str | bytes) -> None:
        data = text.encode() if isinstance(text, str) else text
        self.transcript.write(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))

    def _prompt(self) -> None:
        self._write(f"{self.base_prompt} ")

    # --- running a line ---------------------------------------------------------------------
    def run_line(self, line: str, timeout: float) -> tuple[list[str], RunResult | None, str | None]:
        """Run one command line; output goes to the transcript as it arrives. Returns
        (args, result, refusal). Callers hold the session; this also guards against overlap."""
        if not self._busy.acquire(timeout=5):
            return [], None, "the console is still running a command"
        try:
            if line.strip() in ("help", "?"):
                changes = ("Changes are allowed on this device." if self.allow_changes
                           else "This device is read-only: commands that change something are refused.")
                self._write(HELP.format(changes=changes))
                return ["help"], RunResult(0, ""), None
            try:
                args = parse(line)
                if not args:
                    return [], None, None
                check(args, self.allow_changes)
            except Refused as exc:
                self._write(f"refused: {exc}\r\n")
                self.audit(parse_safe(line), None, str(exc))
                return parse_safe(line), None, str(exc)
            result = self.runner.run(args, timeout, on_output=self._write)
            if result.output and not result.output.endswith("\n"):
                self._write("\r\n")
            if result.timed_out:
                self._write(f"[stopped: no result within {int(timeout)}s]\r\n")
            elif result.interrupted:
                self._write("^C\r\n")
            elif result.exit_code:
                self._write(f"[exit {result.exit_code}]\r\n")
            self.audit(args, result, None)
            return args, result, None
        finally:
            self._busy.release()

    def execute(self, line: str, timeout: float):
        """For /execute: as if the line were typed at the prompt."""
        self._write(f"{line}\r\n")
        try:
            return self.run_line(line, timeout)
        finally:
            self._prompt()

    # --- the channel interface (terminal relay, admin input) ------------------------------
    def recv_ready(self) -> bool:
        return False  # output is written to the transcript directly

    def recv(self, _n: int) -> bytes:
        return b""

    def exit_status_ready(self) -> bool:
        return self.closed

    def resize_pty(self, width: int, height: int) -> None:
        pass

    def write_channel(self, text: str) -> None:
        self.sendall(text.encode())

    def read_channel_timing(self, last_read: float = 1.5, read_timeout: float = 15) -> str:
        deadline = time.monotonic() + read_timeout
        while self._busy.locked() and time.monotonic() < deadline:
            time.sleep(0.1)
        return self.base_prompt + " "

    def sendall(self, data: bytes) -> None:
        """Keystrokes from a terminal: a minimal line editor."""
        for ch in data.decode(errors="ignore"):
            if self._esc:  # skip escape sequences (arrow keys etc.)
                self._esc += ch
                if len(self._esc) > 1 and (ch.isalpha() or ch == "~") or len(self._esc) > 8:
                    self._esc = ""
                continue
            if ch == "\x1b":
                self._esc = ch
                continue
            if self._busy.locked():  # a command is running: only Ctrl-C does anything
                if ch == "\x03":
                    self.runner.cancel()
                continue
            if ch in "\r\n":
                if ch == "\n" and self._last == "\r":
                    self._last = ch
                    continue
                self._write("\r\n")
                line, self._line = self._line, ""
                if line.strip():
                    threading.Thread(target=self._run_typed, args=(line,), daemon=True).start()
                else:
                    self._prompt()
            elif ch in "\x7f\b":
                if self._line:
                    self._line = self._line[:-1]
                    self._write("\b \b")
            elif ch == "\x03":
                self._line = ""
                self._write("^C\r\n")
                self._prompt()
            elif ch == "\x15":  # Ctrl-U
                self._write("\b \b" * len(self._line))
                self._line = ""
            elif ch == "\t":
                self._line += " "
                self._write(" ")
            elif ch.isprintable():
                self._line += ch
                self._write(ch)
            self._last = ch

    def _run_typed(self, line: str) -> None:
        try:
            self.run_line(line, self.max_timeout)
        finally:
            self._prompt()

    def close(self) -> None:
        self.closed = True
        self.runner.close()


def parse_safe(line: str) -> list[str]:
    try:
        return parse(line)
    except Refused:
        return [line[:200]]


class GovcSessions:
    """govc consoles in the shared session pool, keyed (owner, device, "govc") like SSH sessions."""

    def __init__(self, pool, *, binary: str | None, verify_tls: bool, max_bytes: int, max_timeout: int,
                 audit: Callable[..., None]):
        self.pool, self.binary, self.verify_tls = pool, binary, verify_tls
        self.max_bytes, self.max_timeout, self.audit = max_bytes, max_timeout, audit

    def _connect(self, device: dict, secrets: dict, owner: str, actor: str):
        key = (owner, device["id"], "govc")

        def audit(args, result, refusal):
            current = dict(self.pool.all()).get(key)
            who = "admin" if owner == "admin" or (current and current.human_control) else actor
            self.audit(who, device["id"], args, result, refusal, secrets)

        def connect(transcript):
            runner = Runner(device, secrets, binary=govc_binary(self.binary), verify_tls=self.verify_tls,
                            max_bytes=self.max_bytes)
            return Console(device, runner, transcript, allow_changes=bool(device.get("govc_write")),
                           max_timeout=self.max_timeout, audit=audit)
        return key, connect

    def session(self, device: dict, secrets: dict, owner: str, actor: str):
        """Open (or reuse) the console, e.g. for a terminal. Raises HumanInControl if an administrator holds it."""
        from .ssh import HumanInControl

        key, connect = self._connect(device, secrets, owner, actor)
        current = dict(self.pool.all()).get(key)
        if current is not None and current.human_control:
            raise HumanInControl()
        if current is not None and (current.agent_attached or current.lock.locked()):
            return current
        session, _ = self.pool.acquire(key, device, connect, lambda c: not c.closed, "govc")
        self.pool.release(session)
        return session

    def test(self, device: dict, secrets: dict) -> tuple[bool, str]:
        """Run `govc about` once, outside any session."""
        from .devices import scrub_output

        runner = Runner(device, secrets, binary=govc_binary(self.binary), verify_tls=self.verify_tls,
                        max_bytes=self.max_bytes)
        try:
            result = runner.run(["about"], 30)
        finally:
            runner.close()
        lines = [ln.strip() for ln in result.output.splitlines() if ln.strip()]
        if result.exit_code == 0:
            name = next((ln.split(":", 1)[1].strip() for ln in lines if ln.startswith("FullName:")), "connected")
            changes = "changes allowed" if device.get("govc_write") else "read-only"
            return True, f"govc about: {name} ({changes})"
        return False, scrub_output(lines[-1] if lines else "govc failed", secrets)

    def execute(self, device: dict, secrets: dict, command: str, timeout: int, *, owner: str, actor: str):
        from .devices import scrub_output
        from .ssh import ExecResult, HumanInControl, _human_in_control

        key, connect = self._connect(device, secrets, owner, actor)
        current = dict(self.pool.all()).get(key)
        if current is not None and current.human_control:
            return _human_in_control("govc")
        if current is not None and current.agent_attached:
            return ExecResult(False, "", "Your terminal (cgw term) is attached to this govc console; detach it "
                              "first, or use the terminal", "terminal_attached", mode="govc")
        try:
            session, reused = self.pool.acquire(key, device, connect, lambda c: not c.closed, "govc")
        except HumanInControl:
            return _human_in_control("govc")
        except FileNotFoundError as exc:
            return ExecResult(False, "", str(exc), "unavailable", mode="govc")
        except Exception as exc:  # noqa: BLE001
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), "error", mode="govc")
        try:
            _args, result, refusal = session.conn.execute(command, min(timeout, self.max_timeout))
        finally:
            self.pool.release(session)
        if refusal:
            res = ExecResult(False, "", f"Refused: {refusal}", "refused")
        elif result is None:
            res = ExecResult(True, "")
        else:
            output = scrub_output(result.output, secrets)
            if result.timed_out:
                res = ExecResult(False, output, f"No result within {timeout}s, so govc was stopped "
                                 "(the console is kept).", "timeout", truncated=result.truncated)
            elif result.exit_code:
                res = ExecResult(False, output, f"govc exited with status {result.exit_code}", "nonzero_exit",
                                 exit_code=result.exit_code, truncated=result.truncated)
            else:
                res = ExecResult(True, output, exit_code=0, truncated=result.truncated)
        res.mode, res.session_reused = "govc", reused
        return res
