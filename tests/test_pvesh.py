"""pvesh (Proxmox) through the gateway: policy, quoting on the node, root vs sudo, the console."""

import json
import shlex
import threading
import time

import pytest

from app import pvesh
from app.console import Refused
from app.ssh import SSHExecutor

from .conftest import add_device, bearer, new_token

EXECUTED: list[str] = []


class FakeExecChannel:
    """An SSH exec channel on a Proxmox node that runs pvesh (as far as these tests need)."""

    def __init__(self):
        self.out, self.code, self.closed, self.lock = bytearray(), None, False, threading.Lock()

    def get_pty(self, **kw):
        self.pty = kw

    def send(self, data):
        self.sent = getattr(self, "sent", b"") + data

    def exec_command(self, command):
        EXECUTED.append(command)
        argv = shlex.split(command)
        if argv[:2] == ["sudo", "-n"]:
            argv = argv[2:]
        assert argv[0] == "/usr/bin/pvesh"
        args = argv[1:]
        if args[:2] == ["get", "/version"]:
            self._done(json.dumps({"version": "8.3.2", "release": "8.3"}) + "\n", 0)
        elif args[:2] in (["get", "/nodes"], ["ls", "/nodes"]):
            self._done("pve1 online\n", 0)
        elif args[:2] == ["get", "/cluster/log"]:
            self._done("login by root@pam password Pve-Root-Pass-1\n", 0)  # a log that echoes a secret
        elif args[:2] == ["get", "/cluster/tasks"]:
            self.out += b"working...\n"  # never finishes
        elif args[0] in ("set", "create", "delete"):
            self._done("", 0)
        else:
            self._done(f"no such path '{args[1] if len(args) > 1 else ''}'\n", 2)

    def _done(self, text, code):
        self.out += text.encode()
        self.code = code

    def recv_ready(self):
        return bool(self.out)

    def recv(self, n):
        with self.lock:
            data, self.out[:] = bytes(self.out[:n]), self.out[n:]
            return data

    def exit_status_ready(self):
        return self.code is not None and not self.out

    def recv_exit_status(self):
        return self.code

    def close(self):
        self.closed = True


class FakeTransport:
    def is_active(self):
        return True

    def open_session(self, timeout=None):
        return FakeExecChannel()


class FakeClient:
    def get_transport(self):
        return FakeTransport()

    def close(self):
        pass


@pytest.fixture
def pve(client, admin, monkeypatch):
    EXECUTED.clear()
    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", lambda self, device, secrets, timeout: FakeClient())

    def add(device_id="pve1", username="root", changes=False):
        fields = dict(id=device_id, name="Proxmox", host="10.5.0.10", device_type="proxmox", protocols=["pvesh"],
                      username=username, password="Pve-Root-Pass-1")
        if changes:
            fields["allow_changes"] = "on"
        add_device(client, admin, **fields)
        return new_token(client, admin, name="pve-agent")
    return add


def run(client, token, command, device="pve1", **kw):
    r = client.post(f"/api/devices/{device}/execute", json={"protocol": "pvesh", "command": command, **kw},
                    headers=bearer(token))
    assert r.status_code == 200, r.text
    return r.json()


# --- policy -------------------------------------------------------------------------------------

def test_policy():
    for line in ["get /version", "ls /nodes", "usage /nodes/pve1/qemu", "help", "help /nodes",
                 "get /cluster/resources --type vm --output-format json", "get //nodes/pve1//status/"]:
        pvesh.check(pvesh.parse(line), allow_changes=False)
    for line in ["set /nodes/pve1/qemu/100/config --memory 4096", "create /nodes/pve1/qemu/100/status/start",
                 "delete /nodes/pve1/qemu/100/snapshot/s1"]:
        with pytest.raises(Refused, match="read-only"):
            pvesh.check(pvesh.parse(line), allow_changes=False)
        pvesh.check(pvesh.parse(line), allow_changes=True)
    for line in ["create /access/ticket --username root@pam --password x", "get /access/ticket",
                 "set /access/password --userid root@pam", "create /nodes/pve1/termproxy",
                 "create /nodes/pve1/qemu/100/vncproxy", "get /nodes/pve1/lxc/101/vncwebsocket",
                 "create /nodes/pve1/execute --commands x", "create /access/users/root@pam/token/agent",
                 "set /access/tfa/root@pam/x", "get /nodes/../access/ticket", "get nodes", "get '/nodes;id'",
                 "shell", "get", "pvesh get /a b'"]:
        with pytest.raises(Refused):
            pvesh.check(pvesh.parse(line), allow_changes=True)
    pvesh.check(pvesh.parse("get /access/users/root@pam/token"), allow_changes=False)  # listing is reading


# --- through the gateway --------------------------------------------------------------------------

def test_pvesh_as_root_and_quoting(client, pve):
    token = pve()
    body = run(client, token, "get /version --output-format json")
    assert body["success"] and body["mode"] == "pvesh" and json.loads(body["output"])["version"] == "8.3.2"
    assert EXECUTED[-1] == "/usr/bin/pvesh get /version --output-format json"
    run(client, token, "get /nodes --note 'a; rm -rf / $(id)'")
    assert EXECUTED[-1] == "/usr/bin/pvesh get /nodes --note 'a; rm -rf / $(id)'"  # one quoted argument
    detail = client.get("/api/devices/pve1", headers=bearer(token)).json()
    assert detail["changes_allowed"] is False and detail["ssh_port"] == 22


def test_pvesh_non_root_uses_sudo(client, pve):
    token = pve(username="agent")
    assert run(client, token, "ls /nodes")["success"]
    assert EXECUTED[-1] == "sudo -n /usr/bin/pvesh ls /nodes"


def test_pvesh_read_only_changes_and_always_blocked(client, pve, admin):
    token = pve()
    refused = run(client, token, "create /nodes/pve1/qemu/100/status/start")
    assert refused["error_type"] == "refused" and "read-only" in refused["error"]
    assert not any("status/start" in c for c in EXECUTED)  # never reached the node
    token2 = pve(device_id="pve2", changes=True)
    assert run(client, token2, "create /nodes/pve2/qemu/100/status/start", device="pve2")["success"]
    assert EXECUTED[-1] == "/usr/bin/pvesh create /nodes/pve2/qemu/100/status/start"
    for command in ["create /nodes/pve2/termproxy", "create /access/users/root@pam/token/x",
                    "create /access/ticket --username root@pam"]:
        assert run(client, token2, command, device="pve2")["error_type"] == "refused"
    audit = client.get("/admin/audit").text
    assert "pvesh.execute" in audit and "status/start" in audit and "refused" in audit


def test_pvesh_output_scrubbed_errors_and_timeout(client, pve):
    token = pve()
    log = run(client, token, "get /cluster/log")
    assert "Pve-Root-Pass-1" not in log["output"] and "********" in log["output"]
    missing = run(client, token, "get /nodes/nope/status")
    assert missing["error_type"] == "nonzero_exit" and missing["exit_code"] == 2
    start = time.monotonic()
    slow = run(client, token, "get /cluster/tasks", timeout=1)
    assert slow["error_type"] == "timeout" and "working" in slow["output"] and time.monotonic() - start < 10
    assert run(client, token, "get /version")["success"]


def test_pvesh_console_terminal_and_test_button(client, pve, admin):
    token = pve()
    with client.websocket_connect("/api/devices/pve1/terminal?protocol=pvesh", headers=bearer(token)) as ws:
        text = ""
        for _ in range(300):
            msg = ws.receive()
            text += (msg.get("bytes") or b"").decode()
            if "pvesh pve1> " in text:
                break
        ws.send_json({"type": "input", "data": "ls /nodes\r"})
        for _ in range(300):
            text += (ws.receive().get("bytes") or b"").decode()
            if "pve1 online" in text:
                break
        assert "pve1 online" in text
    r = client.post("/admin/devices/pve1/test", data={"csrf": admin}, headers={"HX-Request": "true"})
    assert "Proxmox VE 8.3.2" in r.text and "read-only" in r.text
    assert "pvesh" in client.get("/admin/devices").text
