"""pvesh (the Proxmox VE API shell) for agents, run on the Proxmox node over SSH.

pvesh is not a remote client: it runs on a node and talks to the local API as the user running it,
normally root. So the gateway logs in to the node over SSH (the device's SSH settings, credentials and
pinned host key) and runs `/usr/bin/pvesh ARGS` there, every argument shell-quoted. As a non-root
account it runs `sudo -n /usr/bin/pvesh ARGS`; a sudoers rule can then restrict pvesh at the OS level too.

Each agent gets a "pvesh console" (`pvesh pve1> `), shared machinery with govc (see console.py).

What may run (see `check`):
* `get`, `ls`, `usage` and `help` always (they only read);
* `set`, `create` and `delete` only on devices with "allow changes";
* never: API paths that hand out credentials, tickets or consoles (`/access/ticket`, `/access/password`,
  creating API tokens, termproxy/vncproxy/spiceproxy/vncwebsocket) and the batch `/nodes/{node}/execute`.
"""

from __future__ import annotations

import re
import shlex
import time
from typing import Callable

from .console import ConsoleSessions, Refused, RunResult
from .console import parse as _parse

READ = {"get", "ls", "usage", "help"}
WRITE = {"set", "create", "delete"}
PATH_RE = re.compile(r"^/[A-Za-z0-9._@:=+,/-]*$")
NODE = r"/nodes/[^/]+"
GUEST = NODE + r"/(qemu|lxc)/[^/]+"
ALWAYS_BLOCKED = [  # (pattern, why)
    (r"^/access/(ticket|password|vncticket)$", "it issues login tickets or changes passwords"),
    (r"^/access/openid/.*", "it handles logins"),
    (rf"^{NODE}/(termproxy|vncshell|spiceshell|vncwebsocket)$", "it opens a console on the node"),
    (rf"^{GUEST}/(termproxy|vncproxy|spiceproxy|vncwebsocket|mtunnel|mtunnelwebsocket)$",
     "it opens a console or tunnel to the guest"),
    (rf"^{NODE}/execute$", "it runs a batch of other API calls"),
]
WRITE_BLOCKED = [  # blocked for set/create/delete even when changes are allowed
    (r"^/access/users/[^/]+/token(/.*)?$", "API tokens are credentials; create them yourself in Proxmox"),
    (r"^/access/tfa(/.*)?$", "it changes two-factor authentication"),
]


def parse(line: str) -> list[str]:
    return _parse(line, "pvesh")


def normalize(path: str) -> str:
    if not PATH_RE.match(path):
        raise Refused(f"API paths look like /nodes/pve1/qemu; {path!r} is not one")
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise Refused("API paths cannot contain . or ..")
    return "/" + "/".join(parts)


def check(args: list[str], allow_changes: bool) -> str:
    """Raise Refused unless this pvesh invocation may run; returns the subcommand."""
    if not args:
        raise Refused("no command given")
    verb = args[0]
    if verb not in READ | WRITE:
        raise Refused("use pvesh get|ls|usage|set|create|delete|help with an API path, e.g. `get /nodes`")
    if verb == "help" and len(args) == 1:
        return verb
    if len(args) < 2:
        raise Refused(f"`{verb}` needs an API path, e.g. `{verb} /nodes`")
    path = normalize(args[1])
    for pattern, why in ALWAYS_BLOCKED:
        if re.match(pattern, path):
            raise Refused(f"{path} is not available through the gateway: {why}")
    if verb in WRITE:
        for pattern, why in WRITE_BLOCKED:
            if re.match(pattern, path):
                raise Refused(f"`{verb} {path}` is not available through the gateway: {why}")
        if not allow_changes:
            raise Refused(f"`{verb}` changes something, and this device allows read-only pvesh commands only "
                          "(get, ls, usage); an administrator can allow changes in the device settings")
    return verb


class SshRunner:
    """Runs pvesh on the node over one SSH connection (a fresh exec channel per command)."""

    def __init__(self, device: dict, secrets: dict, connect: Callable[[dict, dict], object], max_bytes: int):
        self.device, self.secrets, self.connect, self.max_bytes = device, secrets, connect, max_bytes
        self.client = connect(device, secrets)  # login failures surface when the console is opened
        root = (device.get("username") or "") == "root"
        self.prefix = "/usr/bin/pvesh" if root else "sudo -n /usr/bin/pvesh"
        self.chan = None
        self._cancelled = False

    def _transport(self):
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            self.client.close()
            self.client = self.connect(self.device, self.secrets)
            transport = self.client.get_transport()
        return transport

    def run(self, args: list[str], timeout: float, on_output: Callable[[bytes], None] | None = None) -> RunResult:
        chan = self._transport().open_session(timeout=30)
        # A pty, so that Ctrl-C and closing the channel stop pvesh on the node (without one, the remote
        # process outlives the channel). Wide and "dumb": no reflowed tables, no colours.
        chan.get_pty(term="dumb", width=400, height=50)
        chan.exec_command(f"{self.prefix} {shlex.join(args)}")
        self.chan, self._cancelled = chan, False
        out, truncated, timed_out = bytearray(), False, False
        deadline = time.monotonic() + timeout
        try:
            while not self._cancelled:
                if chan.recv_ready():
                    chunk = chan.recv(65536)
                    if on_output:
                        on_output(chunk)
                    room = self.max_bytes - len(out)
                    if room > 0:
                        out += chunk[:room]
                    truncated = truncated or len(chunk) > room
                    continue
                if chan.exit_status_ready():
                    break
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                time.sleep(0.02)
            finished = chan.exit_status_ready() and not self._cancelled and not timed_out
            code = chan.recv_exit_status() if finished else None
            if not finished:
                chan.send(b"\x03")  # Ctrl-C on the node's terminal
                time.sleep(0.3)
        finally:
            chan.close()  # hangs up the pty: anything still running gets SIGHUP
            self.chan = None
        text = out.decode(errors="replace").replace("\r\n", "\n")
        return RunResult(code, text, truncated, timed_out, self._cancelled and not timed_out)

    def cancel(self) -> None:
        self._cancelled = True

    def close(self) -> None:
        self.cancel()
        try:
            self.client.close()
        except Exception:  # noqa: BLE001
            pass


HELP = """pvesh console: the Proxmox VE API on this node. Type pvesh commands without `pvesh`, e.g.
  get /version | get /cluster/resources --type vm | ls /nodes | get /nodes/NODE/status
  get /nodes/NODE/qemu --output-format json | get /nodes/NODE/qemu/VMID/config | usage /nodes/NODE/qemu
  set /nodes/NODE/qemu/VMID/config --memory 4096 | create /nodes/NODE/qemu/VMID/status/start
Add --output-format json (or json-pretty) for structured output. Ctrl-C stops a command. {changes}
"""


class PveshSessions(ConsoleSessions):
    tool = "pvesh"
    HELP = HELP

    def __init__(self, pool, *, connect: Callable[[dict, dict], object], max_bytes: int, max_timeout: int,
                 audit: Callable[..., None]):
        super().__init__(pool, max_bytes=max_bytes, max_timeout=max_timeout, audit=audit)
        self.connect = connect

    def make_runner(self, device: dict, secrets: dict) -> SshRunner:
        return SshRunner(device, secrets, self.connect, self.max_bytes)

    def check(self, args: list[str], allow_changes: bool) -> str:
        return check(args, allow_changes)

    def target(self, device: dict) -> str:
        return f"{device['host']}, over SSH"

    def test(self, device: dict, secrets: dict) -> tuple[bool, str]:
        """Run `pvesh get /version` once, outside any session."""
        import json

        from .devices import scrub_output

        runner = self.make_runner(device, secrets)
        try:
            result = runner.run(["get", "/version", "--output-format", "json"], 30)
        finally:
            runner.close()
        if result.exit_code == 0:
            try:
                version = json.loads(result.output).get("version", "?")
            except ValueError:
                version = result.output.strip()[:60]
            changes = "changes allowed" if device.get("allow_changes") else "read-only"
            return True, f"pvesh get /version: Proxmox VE {version} ({changes})"
        lines = [ln.strip() for ln in result.output.splitlines() if ln.strip()]
        return False, scrub_output(lines[-1] if lines else f"pvesh failed (exit {result.exit_code})", secrets)
