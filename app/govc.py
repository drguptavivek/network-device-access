"""govc (VMware's vSphere CLI) for agents, without ever giving them the credentials.

The gateway runs govc itself, with the device's URL and credentials only in govc's own environment, and
the agent's words only as an argument list (no shell). Every session is a small pseudo-terminal, a
"govc console" (`govc vc01> `), so it works with the rest of the session machinery: transcripts, the
browser terminal (watch / Take over), `cgw term` and hand-off links.

The console itself is shared with pvesh (see console.py). What may run (see `check`):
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
from typing import Callable

from .console import ConsoleSessions, Refused, RunResult
from .console import parse as _parse
from .tls import Pinning, url_endpoint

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


def parse(line: str) -> list[str]:
    return _parse(line, "govc")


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


class Runner:
    """Runs govc for one device: credentials only in its environment, a private GOVMOMI_HOME (so the
    login session is reused between commands and removed with the session)."""

    def __init__(self, device: dict, secrets: dict, *, binary: str, tls: Pinning, max_bytes: int):
        if not device.get("username") or not secrets.get("password"):
            raise ValueError("Missing credentials for govc: username and password")
        self.binary, self.max_bytes = binary, max_bytes
        ep = url_endpoint(device["base_url"])
        pinned = tls.pin_now(device, ep)  # learn or check the certificate before govc sends the password
        self.home = tempfile.mkdtemp(prefix="govc-")  # 0700
        self.env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": self.home, "GOVMOMI_HOME": self.home,
            "GOVC_URL": device["base_url"], "GOVC_USERNAME": device["username"],
            "GOVC_PASSWORD": secrets["password"], "GOVC_INSECURE": "false" if tls.verify_tls or pinned else "true",
            "GOVC_PERSIST_SESSION": "true", "TERM": "dumb", "LANG": "C.UTF-8",
        }
        if pinned:  # govc then accepts only this certificate (unless a system CA vouches for it)
            known_hosts = os.path.join(self.home, "tls_known_hosts")
            with open(known_hosts, "w") as fh:
                fh.write(f"{ep} {pinned}\n")
            self.env["GOVC_TLS_KNOWN_HOSTS"] = known_hosts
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


class GovcSessions(ConsoleSessions):
    tool = "govc"
    HELP = HELP
    CERT_MISMATCH = "thumbprint does not match"

    def __init__(self, pool, *, binary: str | None, tls: Pinning, max_bytes: int, max_timeout: int,
                 audit: Callable[..., None]):
        super().__init__(pool, max_bytes=max_bytes, max_timeout=max_timeout, audit=audit)
        self.binary, self.tls = binary, tls

    def make_runner(self, device: dict, secrets: dict) -> Runner:
        return Runner(device, secrets, binary=govc_binary(self.binary), tls=self.tls,
                      max_bytes=self.max_bytes)

    def check(self, args: list[str], allow_changes: bool) -> str:
        return check(args, allow_changes)

    def target(self, device: dict, secrets: dict) -> str:
        return device["base_url"]

    def test(self, device: dict, secrets: dict) -> tuple[bool, str]:
        """Run `govc about` once, outside any session."""
        from .devices import scrub_output

        runner = self.make_runner(device, secrets)
        try:
            result = runner.run(["about"], 30)
        finally:
            runner.close()
        lines = [ln.strip() for ln in result.output.splitlines() if ln.strip()]
        if result.exit_code == 0:
            name = next((ln.split(":", 1)[1].strip() for ln in lines if ln.startswith("FullName:")), "connected")
            changes = "changes allowed" if device.get("allow_changes") else "read-only"
            return True, f"govc about: {name} ({changes})"
        return False, scrub_output(lines[-1] if lines else "govc failed", secrets)
