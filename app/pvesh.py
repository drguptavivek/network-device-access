"""A pvesh console (the Proxmox VE API shell's commands) for agents.

Two backends, chosen per device:
* **API token** (the device has an API token stored): the gateway makes the same API calls itself, over
  HTTPS to the device's base URL, with the token (`ApiRunner`). Nothing is installed or configured on
  the nodes, and the token's own Proxmox permissions (e.g. the PVEAuditor role) limit what it can do.
* **SSH** (no token): pvesh is not a remote client; it runs on a node as the user running it, normally
  root. So the gateway logs in over SSH and runs `/usr/bin/pvesh ARGS` there, every argument
  shell-quoted, or `sudo -n /usr/bin/pvesh ARGS` as a non-root account (`SshRunner`).

Each agent gets a "pvesh console" (`pvesh pve1> `), shared machinery with govc (see console.py).

What may run (see `check`):
* `get`, `ls`, `usage` and `help` always (they only read);
* `set`, `create` and `delete` only on devices with "allow changes";
* never: API paths that hand out credentials, tickets or consoles (`/access/ticket`, `/access/password`,
  termproxy/vncproxy/spiceproxy/vncwebsocket), the batch `/nodes/{node}/execute`, the guest agent's
  file and exec calls, the QEMU monitor and sendkey, backup file-restore and ACME DNS plugins;
* never changes under `/access` (users, API tokens, ACLs, realms, two-factor), even with "allow changes".
"""

from __future__ import annotations

import json
import re
import shlex
import threading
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
    (rf"^{GUEST}/agent/(file-read|file-write|exec|exec-status|set-user-password)$",
     "it reads or writes files, runs programs or sets passwords inside the guest"),
    (rf"^{GUEST}/(monitor|sendkey)$", "it sends commands or keystrokes to the guest"),
    (rf"^{NODE}/storage/[^/]+/file-restore(/.*)?$", "it reads files out of backups"),
    (r"^/cluster/acme/plugins(/.*)?$", "ACME DNS plugins hold DNS provider credentials"),
]
WRITE_BLOCKED = [  # blocked for set/create/delete even when changes are allowed
    (r"^/access(/.*)?$", "users, API tokens, permissions, realms and two-factor settings are managed in "
                         "Proxmox itself, not by agents"),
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


OUTPUT_OPTIONS = {"--noborder", "--noheader", "--human-readable", "--quiet"}  # pvesh table options
FORMATS = ("text", "json", "json-pretty", "yaml")
LS_KEYS = ("subdir", "name", "node", "vmid", "storage", "iface", "id", "userid", "groupid", "roleid",
           "realm", "volid", "upid", "type")


def api_options(rest: list[str]) -> tuple[dict, str]:
    """pvesh-style `--key value` / `--key=value` / `--flag` options → (API parameters, output format)."""
    params: dict[str, object] = {}
    fmt = "text"
    i = 0
    while i < len(rest):
        token = rest[i]
        if not token.startswith("-") or token in ("-", "--"):
            raise Refused(f"unexpected argument {token!r}: options look like --name value")
        name, eq, value = token.lstrip("-").partition("=")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", name):
            raise Refused(f"{token!r} is not an option name")
        i += 1
        if not eq:
            if i < len(rest) and not rest[i].startswith("--"):
                value, i = rest[i], i + 1
            elif token in OUTPUT_OPTIONS:
                continue
            else:
                value = "1"  # a flag, as pvesh treats one
        if name == "output-format":
            if value not in FORMATS:
                raise Refused(f"--output-format is one of {', '.join(FORMATS)}")
            fmt = value
            continue
        if "--" + name in OUTPUT_OPTIONS:
            continue
        old = params.get(name)
        params[name] = value if old is None else (old if isinstance(old, list) else [old]) + [value]
    return params, fmt


def render(data, fmt: str, ls: bool = False) -> str:
    if ls and isinstance(data, list):
        names = []
        for item in data:
            key = next((k for k in LS_KEYS if isinstance(item, dict) and k in item), None)
            names.append(str(item[key]) if key else json.dumps(item, sort_keys=True))
        return "\n".join(names) + ("\n" if names else "")
    if fmt == "json":
        return json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n"
    if isinstance(data, str) and fmt == "text":  # e.g. a task id (UPID) from create
        return data + "\n"
    if data is None:
        return ""
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


class ProxmoxAuthenticationError(Exception):
    """The API rejected the token (classified as auth_failed)."""


class ApiRunner:
    """Runs pvesh-style commands as Proxmox API calls with the device's API token (no SSH, nothing on
    the node). get/ls → GET, set → PUT, create → POST, delete → DELETE. Output is JSON."""

    METHODS = {"get": "GET", "ls": "GET", "set": "PUT", "create": "POST", "delete": "DELETE"}

    def __init__(self, device: dict, secrets: dict, tls, max_bytes: int):
        from .http_api import proxmox_api

        self.max_bytes = max_bytes
        self.api, self.ctx = proxmox_api(device, {"api_token": secrets.get("api_token")}, tls, 60)
        self._cancelled = False

    def run(self, args: list[str], timeout: float, on_output: Callable[[bytes], None] | None = None) -> RunResult:
        from proxmoxer.core import ResourceException

        verb = args[0]
        if verb in ("usage", "help"):
            return RunResult(1, f"`{verb}` needs pvesh on the node, and this device uses the API with a token. "
                             "The API reference is at https://pve.proxmox.com/pve-docs/api-viewer/\n",
                             False, False, False)
        path = normalize(args[1])
        try:
            params, fmt = api_options(args[2:])
        except Refused as exc:
            return RunResult(255, f"{exc}\n", False, False, False)
        box: dict = {}

        def work():
            from .tls import using

            try:
                with using(self.ctx):  # in this worker thread: proxmoxer's own requests are pinned too
                    method, resource = self.METHODS[verb], self.api(path.strip("/") or None)
                    if method in ("GET", "DELETE"):
                        box["data"] = resource._request(method, params=params)
                    else:
                        box["data"] = resource._request(method, data=params)
            except BaseException as exc:  # noqa: BLE001  (re-raised or reported below)
                box["error"] = exc

        self._cancelled = False
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        deadline = time.monotonic() + timeout
        while worker.is_alive() and not self._cancelled and time.monotonic() < deadline:
            worker.join(0.05)
        if worker.is_alive():  # the request can't be recalled: a change may still be made by the server
            timed_out = not self._cancelled
            note = "" if verb in ("get", "ls") else " (the request was sent: Proxmox may still carry it out)"
            text = f"no answer from the Proxmox API{note}\n"
            if on_output:
                on_output(text.encode())
            return RunResult(None, text, False, timed_out, not timed_out)
        error = box.get("error")
        if isinstance(error, ResourceException) and error.status_code == 401:
            raise ProxmoxAuthenticationError("the Proxmox API rejected the API token (HTTP 401)")
        if isinstance(error, ResourceException):
            text = f"HTTP {error.status_code}: {error.status_message}\n"
            if error.errors:
                text += "".join(f"  {k}: {v}\n" for k, v in sorted(error.errors.items()))
            elif error.content and error.content != error.status_message:
                text += f"{error.content}\n"
            code = 1
        elif error is not None:
            raise error  # connection or login problems: classified like other errors
        else:
            text, code = render(box.get("data"), fmt, ls=verb == "ls"), 0
        data = text.encode()
        truncated = len(data) > self.max_bytes
        data = data[: self.max_bytes]
        if on_output:
            on_output(data)
        return RunResult(code, data.decode(errors="ignore"), truncated, False, False)

    def cancel(self) -> None:
        self._cancelled = True

    def close(self) -> None:
        self.cancel()


HELP = """pvesh console: the Proxmox VE API on this node. Type pvesh commands without `pvesh`, e.g.
  get /version | get /cluster/resources --type vm | ls /nodes | get /nodes/NODE/status
  get /nodes/NODE/qemu --output-format json | get /nodes/NODE/qemu/VMID/config | usage /nodes/NODE/qemu
  set /nodes/NODE/qemu/VMID/config --memory 4096 | create /nodes/NODE/qemu/VMID/status/start
Add --output-format json (or json-pretty) for structured output. Ctrl-C stops a command. {changes}
On devices with an API token, commands run as API calls: output is JSON and `usage` is not available.
"""


class PveshSessions(ConsoleSessions):
    tool = "pvesh"
    HELP = HELP

    def __init__(self, pool, *, connect: Callable[[dict, dict], object], tls, max_bytes: int,
                 max_timeout: int, audit: Callable[..., None]):
        super().__init__(pool, max_bytes=max_bytes, max_timeout=max_timeout, audit=audit)
        self.connect, self.tls = connect, tls

    @staticmethod
    def uses_api(device: dict, secrets: dict) -> bool:
        return bool(secrets.get("api_token") and device.get("base_url"))

    def make_runner(self, device: dict, secrets: dict) -> ApiRunner | SshRunner:
        if self.uses_api(device, secrets):
            return ApiRunner(device, secrets, self.tls, self.max_bytes)
        return SshRunner(device, secrets, self.connect, self.max_bytes)

    def check(self, args: list[str], allow_changes: bool) -> str:
        return check(args, allow_changes)

    def target(self, device: dict, secrets: dict) -> str:
        if self.uses_api(device, secrets):
            return f"{device['base_url']}, API token"
        return f"{device['host']}, over SSH"

    def test(self, device: dict, secrets: dict) -> tuple[bool, str]:
        """Run `pvesh get /version` once (over the API or SSH), outside any session."""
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
            how = "API token" if self.uses_api(device, secrets) else "SSH"
            return True, f"pvesh get /version ({how}): Proxmox VE {version} ({changes})"
        lines = [ln.strip() for ln in result.output.splitlines() if ln.strip()]
        return False, scrub_output(lines[-1] if lines else f"pvesh failed (exit {result.exit_code})", secrets)
