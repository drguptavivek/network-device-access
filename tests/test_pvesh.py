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


# --- the API backend (device has an API token: no SSH, nothing on the node) ------------------------

API_CALLS: list[tuple[str, str, str, str]] = []  # (method, url, body, Authorization header)
GOOD_TOKEN = "root@pam!agent=0f3c9b2a-1111-2222-3333-444455556666"


@pytest.fixture
def pve_api(client, admin, monkeypatch):
    """Proxmox's API behind the real proxmoxer client: requests' transport is replaced."""
    import requests
    from requests.adapters import HTTPAdapter

    API_CALLS.clear()

    def send(self, request, **kw):
        auth = request.headers.get("Authorization", "")
        body = request.body.decode() if isinstance(request.body, bytes) else (request.body or "")
        API_CALLS.append((request.method, request.url, body, auth))
        path = request.url.split("/api2/json", 1)[1]
        status, payload = 200, None
        if auth != f"PVEAPIToken={GOOD_TOKEN}":
            status, payload = 401, {"data": None}
        elif path == "/version":
            payload = {"data": {"version": "8.3.2", "release": "8.3"}}
        elif path in ("/nodes", "/nodes/"):
            payload = {"data": [{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "offline"}]}
        elif path.startswith("/cluster/resources"):
            payload = {"data": [{"vmid": 100, "name": "web01", "type": "qemu"}]}
        elif path == "/cluster/log":
            payload = {"data": [{"msg": f"token {GOOD_TOKEN} used"}]}
        elif path == "/cluster/tasks":
            time.sleep(3)
            payload = {"data": []}
        elif request.method in ("PUT", "POST", "DELETE"):
            payload = {"data": "UPID:pve1:0001:task:100:root@pam!agent:"}
        else:
            status, payload = 400, {"data": None, "errors": {"node": "invalid format - value does not look valid"}}
        resp = requests.Response()
        resp.status_code, resp.request, resp.url = status, request, request.url
        resp.reason = "Bad Request" if status == 400 else ("Unauthorized" if status == 401 else "OK")
        resp._content = json.dumps(payload).encode()
        resp.headers["Content-Type"] = "application/json"
        return resp

    monkeypatch.setattr(HTTPAdapter, "send", send)
    monkeypatch.setattr(SSHExecutor, "_paramiko_connect",
                        lambda *a, **k: pytest.fail("the API backend must not use SSH"))

    def add(device_id="pve1", changes=False, token=GOOD_TOKEN):
        fields = dict(id=device_id, name="Proxmox", host="10.5.0.10", device_type="proxmox", protocols=["pvesh"],
                      api_token=token)
        if changes:
            fields["allow_changes"] = "on"
        add_device(client, admin, **fields)
        return new_token(client, admin, name="pve-agent")
    return add


def test_api_options():
    assert pvesh.api_options(["--type", "vm", "--output-format", "json"]) == ({"type": "vm"}, "json")
    assert pvesh.api_options(["--memory=4096", "--force", "--noborder", "--delete", "a", "--delete", "b"]) == (
        {"memory": "4096", "force": "1", "delete": ["a", "b"]}, "text")
    for bad in (["vm"], ["--output-format", "xml"], ["--a;b", "1"]):
        with pytest.raises(Refused):
            pvesh.api_options(bad)


def test_pvesh_api_reads(client, pve_api):
    token = pve_api()
    detail = client.get("/api/devices/pve1", headers=bearer(token)).json()
    assert detail["base_url"] == "https://10.5.0.10"  # derived from the host
    body = run(client, token, "get /version --output-format json")
    assert body["success"] and json.loads(body["output"])["version"] == "8.3.2"
    method, url, _, auth = API_CALLS[-1]
    assert (method, url) == ("GET", "https://10.5.0.10:8006/api2/json/version") and GOOD_TOKEN in auth
    body = run(client, token, "get /cluster/resources --type vm")
    assert json.loads(body["output"])[0]["name"] == "web01" and API_CALLS[-1][1].endswith("resources?type=vm")
    assert run(client, token, "ls /nodes")["output"] == "pve1\npve2\n"
    log = run(client, token, "get /cluster/log")  # output never shows the stored token
    assert "0f3c9b2a" not in log["output"] and "********" in log["output"]
    bad = run(client, token, "get /nodes/nope/status")
    assert bad["error_type"] == "nonzero_exit" and "HTTP 400" in bad["output"] and "invalid format" in bad["output"]
    assert run(client, token, "usage /nodes")["error_type"] == "nonzero_exit"
    start = time.monotonic()
    slow = run(client, token, "get /cluster/tasks", timeout=1)
    assert slow["error_type"] == "timeout" and time.monotonic() - start < 3
    assert "0f3c9b2a" not in client.get("/admin/audit").text


def test_pvesh_api_changes_policy_and_bad_token(client, pve_api, admin):
    token = pve_api()
    assert run(client, token, "set /nodes/pve1/qemu/100/config --memory 4096")["error_type"] == "refused"
    assert not any(m != "GET" for m, *_ in API_CALLS)
    token2 = pve_api(device_id="pve2", changes=True)
    body = run(client, token2, "set /nodes/pve2/qemu/100/config --memory 4096", device="pve2")
    assert body["success"] and body["output"].startswith("UPID:")
    assert API_CALLS[-1][:3] == ("PUT", "https://10.5.0.10:8006/api2/json/nodes/pve2/qemu/100/config", "memory=4096")
    run(client, token2, "delete /nodes/pve2/qemu/100/snapshot/s1 --force", device="pve2")
    assert API_CALLS[-1][:2] == ("DELETE", "https://10.5.0.10:8006/api2/json/nodes/pve2/qemu/100/snapshot/s1?force=1")
    assert run(client, token2, "create /access/users/root@pam/token/x", device="pve2")["error_type"] == "refused"
    token3 = pve_api(device_id="pve3", token="root@pam!agent=wrong-secret")
    denied = run(client, token3, "get /version", device="pve3")
    assert denied["error_type"] == "auth_failed" and "wrong-secret" not in json.dumps(denied)


def test_pvesh_api_console_and_test_button(client, pve_api, admin):
    token = pve_api()
    with client.websocket_connect("/api/devices/pve1/terminal?protocol=pvesh", headers=bearer(token)) as ws:
        text = ""
        for _ in range(300):
            text += (ws.receive().get("bytes") or b"").decode()
            if "pvesh pve1> " in text:
                break
        assert "https://10.5.0.10, API token" in text
        ws.send_json({"type": "input", "data": "ls /nodes\r"})
        for _ in range(300):
            text += (ws.receive().get("bytes") or b"").decode()
            if "pve2" in text:
                break
        assert "pve1\r\npve2" in text
    r = client.post("/admin/devices/pve1/test", data={"csrf": admin}, headers={"HX-Request": "true"})
    assert "pvesh get /version (API token): Proxmox VE 8.3.2" in r.text
