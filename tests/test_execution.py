"""SSH, WinRM, HTTPS API and vSphere execution with mocked connections and vendor libraries."""

import json

import httpx
import netmiko
import paramiko
import pytest

import app.ssh as ssh_mod
from app.ssh import SSHExecutor

from .conftest import add_device, bearer, new_token
from .test_api import HOST_KEY


def run(client, token, device, **body):
    return client.post(f"/api/devices/{device}/execute", json=body, headers=bearer(token)).json()


def api(client, token, device, **body):
    return client.post(f"/api/devices/{device}/request", json=body, headers=bearer(token)).json()


# --- SSH (Paramiko) ---------------------------------------------------------------------------

class FakeChannel:
    def __init__(self, stdout: bytes, stderr: bytes = b"", status: int = 0):
        self.out, self.err, self.status, self.command = stdout, stderr, status, None

    def settimeout(self, t): pass
    def exec_command(self, cmd): self.command = cmd
    def recv_ready(self): return bool(self.out)
    def recv_stderr_ready(self): return bool(self.err)
    def recv(self, n): data, self.out = self.out[:n], self.out[n:]; return data
    def recv_stderr(self, n): data, self.err = self.err[:n], self.err[n:]; return data
    def exit_status_ready(self): return True
    def recv_exit_status(self): return self.status
    def close(self): pass


class FakeClient:
    def __init__(self, channel): self.channel, self.closed = channel, False
    def get_transport(self): return self
    def is_active(self): return not self.closed
    def open_session(self, timeout=None): return self.channel
    def close(self): self.closed = True


@pytest.fixture
def linux(client, admin):
    add_device(client, admin, id="web-01", name="Web 1", host="10.1.1.5", device_type="linux",
               protocols=["ssh"], username="ro", password="LinuxPass-999", host_key=HOST_KEY)
    return new_token(client, admin)


def test_paramiko_execute(client, linux, monkeypatch):
    chan = FakeChannel(b"Ubuntu 24.04 LTS\npassword is LinuxPass-999\n", b"", 0)
    seen = {}

    def fake_connect(self, device, secrets, timeout):
        seen.update(device=device, secrets=secrets)
        return FakeClient(chan)

    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", fake_connect)
    r = client.post("/api/devices/web-01/execute", json={"command": "lsb_release -d"}, headers=bearer(linux))
    body = r.json()
    assert r.status_code == 200 and body["success"] and body["exit_code"] == 0 and body["protocol"] == "ssh"
    assert "Ubuntu 24.04" in body["output"]
    assert "LinuxPass-999" not in body["output"]  # stored credentials scrubbed from output
    assert chan.command == "lsb_release -d"
    assert seen["secrets"]["password"] == "LinuxPass-999"
    audit = client.get("/admin/audit").text
    assert "ssh.execute" in audit and "lsb_release -d" in audit


def test_paramiko_nonzero_exit_and_truncation(client, linux, monkeypatch, app):
    app.state.ssh.max_bytes = 10
    chan = FakeChannel(b"x" * 100, b"oops", 2)
    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", lambda *a: FakeClient(chan))
    body = run(client, linux, "web-01", command="false")
    assert body["success"] is False and body["exit_code"] == 2 and body["error_type"] == "nonzero_exit"
    assert body["truncated"] is True and len(body["output"]) <= 10


def test_connection_failure_is_structured(client, linux, monkeypatch):
    def boom(*a):
        raise paramiko.AuthenticationException("Authentication failed.")

    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", boom)
    body = run(client, linux, "web-01", command="uptime")
    assert body["success"] is False and body["error_type"] == "auth_failed"


class FakeSSHClient:
    """Stands in for paramiko.SSHClient to observe host-key handling."""
    server_key = paramiko.ECDSAKey.generate()
    instances = []

    def __init__(self):
        self.keys, self.policy = paramiko.HostKeys(), None
        FakeSSHClient.instances.append(self)

    def get_host_keys(self): return self.keys
    def set_missing_host_key_policy(self, policy): self.policy = policy
    def connect(self, *a, **k): pass
    def get_transport(self): return self
    def get_remote_server_key(self): return self.server_key
    def close(self): pass


def test_host_key_pinned_on_first_connection(client, admin, app, monkeypatch):
    monkeypatch.setattr(ssh_mod.paramiko, "SSHClient", FakeSSHClient)
    add_device(client, admin, id="new-01", name="New", host="10.1.1.7", device_type="linux",
               protocols=["ssh"], username="ro", password="pw-123456")
    token = new_token(client, admin)
    assert client.post("/admin/devices/new-01/test", data={"csrf": admin}).status_code == 200
    first = FakeSSHClient.instances[-1]
    assert isinstance(first.policy, paramiko.AutoAddPolicy)
    pinned = app.state.db.get_device("new-01")["host_key"]
    assert pinned == f"{FakeSSHClient.server_key.get_name()} {FakeSSHClient.server_key.get_base64()}"
    assert "ssh.hostkey.pinned" in client.get("/admin/audit").text
    # later connections enforce the pinned key
    app.state.ssh.test(app.state.db.get_device("new-01"), {"password": "pw-123456"})
    later = FakeSSHClient.instances[-1]
    assert isinstance(later.policy, paramiko.RejectPolicy)
    assert later.keys.lookup("10.1.1.7") is not None
    assert client.get("/api/devices/new-01", headers=bearer(token)).json()["ssh_host_key_pinned"] is True


# --- SSH (Netmiko) ----------------------------------------------------------------------------

class FakeNetmiko:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs, self.enabled, self.disconnected = kwargs, False, False
        self.known_hosts = open(kwargs["alt_key_file"]).read() if kwargs.get("alt_key_file") else None
        self.remote_conn_pre = FakeSSHClient()
        FakeNetmiko.instances.append(self)

    def enable(self): self.enabled = True
    def is_alive(self): return not self.disconnected
    RETURN = "\n"
    base_prompt = "core-sw-01"

    def write_channel(self, data):  # a careless device that echoes even passwords
        self.typed = getattr(self, "typed", []) + [data]
        asked = getattr(self, "asked", False)  # answering a question: no prompt before the echo
        if self.kwargs.get("session_log") is not None:
            self.kwargs["session_log"].write((data if asked else f"core-sw-01# {data}").encode())
        # the question a command asks (read by read_channel)
        self.pending = data + ("Password: " if data.strip() == "enable" else "Overwrite? [y/n] ")

    def read_channel(self):  # the echoed command, then the question
        out, self.pending = getattr(self, "pending", ""), ""
        if out:
            self.asked = True
            if self.kwargs.get("session_log") is not None:
                self.kwargs["session_log"].write(out.split("\n", 1)[-1].encode())
        return out

    def read_channel_timing(self, last_read=2.0, read_timeout=120.0):
        out = "Password accepted\r\ncore-sw-01# "
        if self.kwargs.get("session_log") is not None:
            self.kwargs["session_log"].write(out.encode())
        return out
    def send_command_timing(self, cmd, **kw): self.timing = getattr(self, "timing", []) + [cmd]; return ""
    def set_base_prompt(self): return "gw-shell"
    def disconnect(self): self.disconnected = True

    def send_command(self, cmd, read_timeout, expect_string=None, strip_prompt=True, auto_find_prompt=True):
        self.sent = getattr(self, "sent", []) + [(cmd, expect_string)]
        self.probes = getattr(self, "probes", []) + [auto_find_prompt]
        if self.kwargs.get("session_log") is not None:  # what a real terminal would show
            self.kwargs["session_log"].write(f"core-sw-01# {cmd}\r\noutput of {cmd}\r\n".encode())
        return f"output of {cmd}"


def test_netmiko_execute_strict_host_keys_no_enable(client, admin, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               protocols=["ssh"], port="2222", username="ro", password="SwitchPass-123",
               enable_password="EnablePass-1", host_key=HOST_KEY)
    token = new_token(client, admin)
    body = run(client, token, "core-sw-01", command="show vlan", timeout=999)
    conn = FakeNetmiko.instances[-1]
    assert body["success"] and body["output"] == "output of show vlan" and body["exit_code"] is None
    assert conn.kwargs["device_type"] == "aruba_aoscx" and conn.kwargs["port"] == 2222
    assert conn.kwargs["ssh_strict"] is True and conn.kwargs["system_host_keys"] is False
    assert conn.known_hosts.strip() == f"[10.0.0.1]:2222 {HOST_KEY}"
    assert conn.enabled is False and conn.disconnected is False  # session kept open for the next command
    client.post("/lock", data={"csrf": admin})
    assert conn.disconnected is True


def test_cisco_ios_first_connection_pins_and_enable_is_opt_in(client, admin, app, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="rtr-01", name="Router", host="10.0.0.254", device_type="cisco_ios",
               username="ro", password="IosPass-123", enable_password="IosEnable-1", use_enable="on")
    token = new_token(client, admin)
    body = run(client, token, "rtr-01", command="show running-config")
    conn = FakeNetmiko.instances[-1]
    assert body["success"] and conn.kwargs["device_type"] == "cisco_ios"
    assert conn.kwargs["ssh_strict"] is False and conn.enabled is True
    assert app.state.db.get_device("rtr-01")["host_key"].startswith("ecdsa-sha2-nistp256 ")


# --- Persistent sessions ---------------------------------------------------------------------

def test_exec_sessions_reused_per_token(client, linux, admin, app, monkeypatch):
    connects = []

    def fake_connect(self, device, secrets, timeout):
        connects.append(device["id"])
        return FakeClient(FakeChannel(b"ok\n"))

    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", fake_connect)
    first = run(client, linux, "web-01", command="uptime")
    second = run(client, linux, "web-01", command="uptime")
    assert first["session_reused"] is False and second["session_reused"] is True
    assert first["mode"] == second["mode"] == "exec" and len(connects) == 1
    other = new_token(client, admin, name="other-agent")
    assert run(client, other, "web-01", command="uptime")["session_reused"] is False  # tokens never share
    assert run(client, linux, "web-01", command="uptime", reset=True)["session_reused"] is False
    assert len(connects) == 3


def test_dead_connection_is_replaced(client, linux, monkeypatch):
    clients = []

    def fake_connect(self, device, secrets, timeout):
        clients.append(FakeClient(FakeChannel(b"ok\n")))
        return clients[-1]

    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", fake_connect)
    run(client, linux, "web-01", command="uptime")
    clients[-1].closed = True  # e.g. device rebooted or dropped the idle connection
    body = run(client, linux, "web-01", command="uptime")
    assert body["success"] and body["session_reused"] is False and len(clients) == 2


def test_cli_state_expect_and_shell_mode(client, admin, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    add_device(client, admin, id="esx01", name="ESXi", host="10.4.0.11", device_type="esxi",
               protocols=["ssh"], username="ro", password="EsxPass-123", host_key=HOST_KEY)
    token = new_token(client, admin)
    n = len(FakeNetmiko.instances)
    run(client, token, "core-sw-01", command="show vlan")
    body = run(client, token, "core-sw-01", command="copy running-config tftp://x", expect=r"\[y/n\]")
    conn = FakeNetmiko.instances[-1]
    assert len(FakeNetmiko.instances) == n + 1 and body["session_reused"] and body["mode"] == "cli"
    assert conn.sent == [("show vlan", ssh_mod._prompt_pattern(conn))]
    assert conn.typed == ["copy running-config tftp://x\n"] and "[y/n]" in body["output"]
    run(client, token, "core-sw-01", command="n")  # the answer goes straight to the waiting prompt
    assert conn.probes == [True, False]
    shell = run(client, token, "esx01", command="cd /var/log", shell=True)
    assert shell["mode"] == "shell" and FakeNetmiko.instances[-1].kwargs["device_type"] == "linux"
    assert FakeNetmiko.instances[-1].timing[0].startswith("export PS1=")  # fixed prompt survives `cd`
    assert run(client, token, "esx01", command="ls", shell=True)["session_reused"] is True
    bad = client.post("/api/devices/esx01/execute", json={"command": "x", "expect": "("}, headers=bearer(token))
    assert bad.status_code == 422


def test_sessions_closed_on_idle_revoke_and_lock(client, admin, app, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    pool = app.state.ssh.pool
    token = new_token(client, admin)
    run(client, token, "core-sw-01", command="show vlan")
    conn = FakeNetmiko.instances[-1]
    pool.idle_seconds = 0
    pool.sweep()
    assert conn.disconnected and pool.keys() == []
    pool.idle_seconds = 300

    run(client, token, "core-sw-01", command="show vlan")
    conn = FakeNetmiko.instances[-1]
    token_id = next(iter(pool.keys()))[0]
    client.post(f"/admin/tokens/{token_id}/revoke", data={"csrf": admin})
    assert conn.disconnected and pool.keys() == []

    token = new_token(client, admin)
    run(client, token, "core-sw-01", command="show vlan")
    conn = FakeNetmiko.instances[-1]
    client.post("/lock", data={"csrf": admin})
    assert conn.disconnected and pool.keys() == []


# --- Session transcripts ---------------------------------------------------------------------

def test_transcript_exec_mode_live_then_saved(client, linux, admin, app, monkeypatch):
    outputs = iter([b"up 3 days\n", b"secret is LinuxPass-999\n"])
    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", lambda *a: FakeClient(None))
    # each command opens a new channel on the same client: give the fake a fresh channel per call
    monkeypatch.setattr(FakeClient, "open_session", lambda self, timeout=None: FakeChannel(next(outputs)))
    run(client, linux, "web-01", command="uptime")
    run(client, linux, "web-01", command="cat /etc/motd")
    live = client.get("/api/devices/web-01/session", headers=bearer(linux)).json()["sessions"]
    assert len(live) == 1 and live[0]["open"] and live[0]["mode"] == "exec"
    text = live[0]["transcript"]
    assert "$ uptime\nup 3 days\n[exit 0]" in text and "$ cat /etc/motd" in text
    assert "LinuxPass-999" not in text and "secret is ********" in text
    assert "session opened: web-01 (10.1.1.5:22), mode exec" in text

    app.state.ssh.pool.close_all()  # as on idle timeout, reset, revoke or lock
    saved = client.get("/api/devices/web-01/session", headers=bearer(linux)).json()["sessions"]
    assert len(saved) == 1 and saved[0]["open"] is False and saved[0]["closed_at"]
    assert "$ uptime" in saved[0]["transcript"] and "session closed" in saved[0]["transcript"]
    assert "LinuxPass-999" not in saved[0]["transcript"]
    audit = client.get("/admin/audit").text
    assert "ssh.session.closed" in audit and "/admin/transcripts/1" in audit
    page = client.get("/admin/transcripts/1").text
    assert "$ uptime" in page and "web-01" in page


def test_transcript_cli_shows_terminal_and_is_private(client, admin, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    token = new_token(client, admin)
    run(client, token, "core-sw-01", command="show vlan")
    run(client, token, "core-sw-01", command="show lldp neighbor-info")
    text = client.get("/api/devices/core-sw-01/session", headers=bearer(token)).json()["sessions"][0]["transcript"]
    assert "core-sw-01# show vlan\noutput of show vlan" in text and "core-sw-01# show lldp neighbor-info" in text
    other = new_token(client, admin, name="other")
    assert client.get("/api/devices/core-sw-01/session", headers=bearer(other)).json()["sessions"] == []


# --- Administrator joins a live session ---------------------------------------------------------

def test_admin_answers_password_prompt_hidden_from_agent(client, admin, app, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    token = new_token(client, admin, name="vlan-audit")
    run(client, token, "core-sw-01", command="enable", expect="Password:")

    listing = client.get("/admin/sessions").text
    assert "core-sw-01" in listing and "vlan-audit" in listing and "waiting at a prompt" in listing
    sid = next(s.sid for _, s in app.state.ssh.pool.all())
    page = client.get(f"/admin/sessions/{sid}").text
    assert "Answer with a secret" in page and "core-sw-01# enable" in page

    r = client.post(f"/admin/sessions/{sid}/input", data={"csrf": admin, "secret": "Hunter2-Enable!"})
    assert "Sent." in r.text and 'id="secret-input"' in r.text
    conn = FakeNetmiko.instances[-1]
    assert conn.typed == ["enable\n", "Hunter2-Enable!\n"]  # really typed into the device session
    session = next(s for _, s in app.state.ssh.pool.all())
    assert session.at_custom_prompt is False  # back at the normal prompt

    views = [client.get("/api/devices/core-sw-01/session", headers=bearer(token)).text,
             client.get(f"/admin/sessions/{sid}/transcript").text]
    for view in views:
        assert "Password accepted" in view and "Hunter2-Enable!" not in view
    audit = client.get("/admin/audit").text
    assert "ssh.session.admin_input" in audit and "(hidden input)" in audit and "Hunter2-Enable!" not in audit

    client.post(f"/admin/sessions/{sid}/input", data={"csrf": admin, "line": "show clock"})
    assert conn.typed[-1] == "show clock\n" and "show clock" in client.get("/admin/audit").text

    client.post(f"/admin/sessions/{sid}/close", data={"csrf": admin})
    assert app.state.ssh.pool.all() == []
    saved = client.get("/api/devices/core-sw-01/session", headers=bearer(token)).json()["sessions"][0]
    assert saved["open"] is False and "Hunter2-Enable!" not in saved["transcript"]
    assert "Hunter2-Enable!" not in client.get("/admin/transcripts/1?raw=1").text
    assert client.get(f"/admin/sessions/{sid}").status_code == 404


def test_live_sessions_admin_only(client, admin, linux, monkeypatch):
    client.cookies.clear()
    r = client.get("/admin/sessions", headers=bearer(linux), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/unlock?next=%2Fadmin%2F")


# --- Cisco structured parsing (Genie) ----------------------------------------------------------

IOS_IP_BRIEF = """Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0     10.0.0.254      YES NVRAM  up                    up
Vlan10                 10.10.0.1       YES manual up                    up
"""


def test_cisco_parse(client, admin, monkeypatch):
    pytest.importorskip("genie")
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    monkeypatch.setattr(FakeNetmiko, "send_command", lambda self, cmd, read_timeout, **kw: IOS_IP_BRIEF)
    add_device(client, admin, id="rtr-01", name="Router", host="10.0.0.254", device_type="cisco_ios",
               username="ro", password="IosPass-123", host_key=HOST_KEY)
    token = new_token(client, admin)
    body = run(client, token, "rtr-01", command="show ip interface brief", parse=True)
    assert body["success"] and body["output"] == IOS_IP_BRIEF and body["parse_error"] is None
    assert body["parsed"]["interface"]["Vlan10"]["ip_address"] == "10.10.0.1"
    unknown = run(client, token, "rtr-01", command="show something invented", parse=True)
    assert unknown["success"] and unknown["parsed"] is None and "No Genie parser" in unknown["parse_error"]
    assert "parsed" not in run(client, token, "rtr-01", command="show ip interface brief")


def test_parse_not_offered_for_other_platforms(client, admin, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", FakeNetmiko)
    add_device(client, admin, id="cx-01", name="CX", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="CxPass-123", host_key=HOST_KEY)
    token = new_token(client, admin)
    body = run(client, token, "cx-01", command="show vlan", parse=True)
    assert body["success"] and body["parsed"] is None and "only for Cisco" in body["parse_error"]


# --- WinRM (pypsrp) ---------------------------------------------------------------------------

class FakePsrp:
    calls = []
    result = ('[{"Name":"vm1","State":2}]', None, False)

    def __init__(self, server, **kw):
        import requests

        FakePsrp.calls.append({"server": server, **kw})
        transport = type("Transport", (), {"session": None, "_build_session": lambda self: requests.Session()})()
        self.wsman = type("WSMan", (), {"transport": transport})()
        FakePsrp.calls[-1]["wsman"] = self.wsman

    def execute_ps(self, script):
        FakePsrp.calls[-1]["script"] = script
        output, errors, had_errors = FakePsrp.result
        streams = type("Streams", (), {"error": errors or []})()
        return output, streams, had_errors


def test_winrm_powershell(client, admin, monkeypatch):
    monkeypatch.setattr("pypsrp.client.Client", FakePsrp)
    add_device(client, admin, id="hv-01", name="Hyper-V", host="10.3.0.5", device_type="hyperv",
               protocols=["winrm", "ssh"], username="CORP\\svc-ro", password="HvPass-12345")
    token = new_token(client, admin)
    body = run(client, token, "hv-01", command="Get-VM | ConvertTo-Json", protocol="winrm")
    call = FakePsrp.calls[-1]
    assert body["success"] and body["protocol"] == "winrm" and json.loads(body["output"])[0]["Name"] == "vm1"
    assert call["server"] == "10.3.0.5" and call["port"] == 5985 and call["ssl"] is False
    assert call["auth"] == "ntlm" and call["cert_validation"] is False
    assert (call["username"], call["password"]) == ("CORP\\svc-ro", "HvPass-12345")
    assert call["script"] == "Get-VM | ConvertTo-Json"
    # winrm is the default when it is the first enabled shell protocol for the type
    assert run(client, token, "hv-01", command="hostname")["protocol"] == "winrm"


def test_winrm_powershell_error(client, admin, monkeypatch):
    monkeypatch.setattr("pypsrp.client.Client", FakePsrp)
    monkeypatch.setattr(FakePsrp, "result", ("", ["Get-VM : Hyper-V was unable to find a virtual machine"], True))
    add_device(client, admin, id="win-02", name="Win", host="10.3.0.6", device_type="windows",
               protocols=["winrm"], winrm_port="5986", username="u", password="p-12345678")
    token = new_token(client, admin)
    body = run(client, token, "win-02", command="Get-VM -Name nope")
    assert body["success"] is False and body["error_type"] == "powershell_error"
    assert "unable to find" in body["error"] and FakePsrp.calls[-1]["ssl"] is True
    adapter = FakePsrp.calls[-1]["wsman"].transport.session.get_adapter("https://10.3.0.6:5986/wsman")
    assert type(adapter).__name__ == "PinnedAdapter"  # HTTPS WinRM: certificate pinned before NTLM


def test_execute_protocol_must_be_enabled(client, admin):
    add_device(client, admin, id="win-01", name="Win", host="10.3.0.9", device_type="windows",
               protocols=["winrm"], username="u", password="p-12345678")
    token = new_token(client, admin)
    r = client.post("/api/devices/win-01/execute", json={"command": "x", "protocol": "ssh"}, headers=bearer(token))
    assert r.status_code == 400


# --- HTTPS APIs (httpx clients) ---------------------------------------------------------------

def test_netbox_token_auth_and_params(client, admin, mock_api):
    add_device(client, admin, id="netbox", name="NetBox", host="netbox.example.org", device_type="netbox",
               protocols=["https"], api_token="nb-token-abcdef123456")
    token = new_token(client, admin)
    mock_api.handler = lambda req: httpx.Response(200, json={"count": 1, "results": [{"name": "sw1"}]})
    body = api(client, token, "netbox", path="/api/dcim/devices/", params={"limit": 100, "site": ["a", "b"]})
    req = mock_api.requests[-1]
    assert body["success"] and body["status_code"] == 200 and body["body"]["count"] == 1
    assert req.headers["authorization"] == "Token nb-token-abcdef123456"
    assert str(req.url) == "https://netbox.example.org/api/dcim/devices/?limit=100&site=a&site=b"


def test_https_rejects_writes_and_destination_override(client, admin, mock_api):
    add_device(client, admin, id="netbox", name="NetBox", host="netbox.example.org", device_type="netbox",
               protocols=["https"], api_token="nb-token-abcdef123456")
    token = new_token(client, admin)
    for payload in ({"method": "POST", "path": "/api/dcim/devices/"},
                    {"method": "DELETE", "path": "/api/dcim/devices/1/"},
                    {"path": "//evil.example/x"}, {"path": "https://evil.example/api/"},
                    {"path": "/api/../../etc"}, {"path": "/api/%2e%2e/x"}):
        r = client.post("/api/devices/netbox/request", json=payload, headers=bearer(token))
        assert r.status_code == 422, payload
    assert mock_api.requests == []
    mock_api.handler = lambda req: httpx.Response(200, json={})
    api(client, token, "netbox", path="/api/status/", headers={"Authorization": "Bearer evil"}, url="https://evil")
    assert mock_api.requests[-1].headers["authorization"].startswith("Token ")
    assert mock_api.requests[-1].url.host == "netbox.example.org"


def test_netbox_next_link_accepted(client, admin, mock_api):
    add_device(client, admin, id="netbox", name="NetBox", host="netbox.example.org", device_type="netbox",
               protocols=["https"], api_token="nb-token-abcdef123456")
    token = new_token(client, admin)
    mock_api.handler = lambda req: httpx.Response(200, json={})
    body = api(client, token, "netbox", path="https://netbox.example.org/api/dcim/devices/?limit=50&offset=50")
    assert body["success"] and mock_api.requests[-1].url.params["offset"] == "50"


def test_redirects_not_followed(client, admin, mock_api):
    add_device(client, admin, id="api", name="API", host="api.example.org", device_type="generic_https",
               protocols=["https"], api_token="tok-123456789")
    token = new_token(client, admin)
    mock_api.handler = lambda req: httpx.Response(302, headers={"location": "https://evil.example/"})
    body = api(client, token, "api", path="/x")
    assert body["status_code"] == 302 and len(mock_api.requests) == 1


def test_vcenter_rest_session_reuse_reauth_and_logout_on_lock(client, admin, mock_api):
    add_device(client, admin, id="vc01", name="vCenter", host="vc01.example.org", device_type="vcenter",
               protocols=["https"], username="ro@vsphere.local", password="VcPass-777")
    token = new_token(client, admin)
    state = {"sid": 0, "expire_next": False}

    def handler(req):
        if req.url.path == "/api/session" and req.method == "POST":
            assert req.headers["authorization"].startswith("Basic ")
            state["sid"] += 1
            return httpx.Response(201, json=f"session-{state['sid']}")
        if req.url.path == "/api/session" and req.method == "DELETE":
            return httpx.Response(204)
        if state["expire_next"]:
            state["expire_next"] = False
            return httpx.Response(401)
        return httpx.Response(200, json=[{"sid": req.headers["vmware-api-session-id"].replace("session-", "n")}])

    mock_api.handler = handler
    call = lambda: api(client, token, "vc01", path="/api/vcenter/vm")["body"][0]["sid"]
    assert call() == "n1"
    assert call() == "n1"  # session reused
    state["expire_next"] = True
    assert call() == "n2"  # transparently re-authenticated
    client.post("/lock", data={"csrf": admin})
    assert ("DELETE", "/api/session") in [(r.method, r.url.path) for r in mock_api.requests]


def test_psm_and_unity_auth(client, admin, mock_api):
    add_device(client, admin, id="psm", name="PSM", host="psm.example.org", device_type="pensando_psm",
               protocols=["https"], username="ro", password="PsmPass-123")
    add_device(client, admin, id="unity", name="Unity", host="unity.example.org", device_type="unity",
               protocols=["https"], username="ro", password="UnityPass-1")
    token = new_token(client, admin)

    def handler(req):
        if req.url.path == "/v1/login":
            assert json.loads(req.content)["tenant"] == "default"
            return httpx.Response(200, headers={"set-cookie": "sid=psm-sid; Path=/"})
        return httpx.Response(200, json={"ok": True})

    mock_api.handler = handler
    assert api(client, token, "psm", path="/configs/workload/v1/workloads")["success"]
    assert api(client, token, "unity", path="/api/types/pool/instances")["success"]
    psm_req, unity_req = mock_api.requests[1], mock_api.requests[2]
    assert "sid=psm-sid" in psm_req.headers["cookie"]
    assert unity_req.headers["x-emc-rest-client"] == "true" and unity_req.headers["authorization"].startswith("Basic")


def test_secret_echo_scrubbed_from_api_body(client, admin, mock_api):
    add_device(client, admin, id="api", name="API", host="api.example.org", device_type="generic_https",
               protocols=["https"], api_token="tok-SECRET-1234")
    token = new_token(client, admin)
    mock_api.handler = lambda req: httpx.Response(200, json={"echo": req.headers["authorization"]})
    assert "tok-SECRET-1234" not in json.dumps(api(client, token, "api", path="/whoami"))


# --- HTTPS APIs (vendor libraries) ------------------------------------------------------------

class FakeRedfish:
    instances = []

    def __init__(self, **kw):
        self.kw, self.logged_in, self.logged_out, self.gets = kw, None, False, []
        FakeRedfish.instances.append(self)

    def login(self, auth): self.logged_in = auth
    def logout(self): self.logged_out = True

    def get(self, path, args=None):
        self.gets.append((path, args))
        resp = type("R", (), {})()
        resp.status, resp.text = 200, json.dumps({"Model": "ProLiant DL380 Gen10", "SerialNumber": "CZ123"})
        resp.getheaders = lambda: {"Content-Type": "application/json"}
        return resp


def test_ilo_via_hpe_library(client, admin, monkeypatch):
    import redfish
    monkeypatch.setattr(redfish, "RedfishClient", FakeRedfish)
    add_device(client, admin, id="ilo-01", name="iLO", host="10.2.0.10", device_type="ilo",
               protocols=["https"], username="ro", password="IloPass-123")
    token = new_token(client, admin)
    body = api(client, token, "ilo-01", path="/redfish/v1/Systems/1", params={"$expand": "."})
    rf = FakeRedfish.instances[-1]
    assert body["success"] and body["body"]["Model"].startswith("ProLiant")
    ctx = rf.kw.pop("ssl_context")
    assert rf.kw == {"base_url": "https://10.2.0.10", "username": "ro", "password": "IloPass-123"}
    assert type(ctx).__name__ == "PinnedContext" and ctx.pin_label == "ilo-01 (10.2.0.10:443)"
    assert rf.logged_in == "session" and rf.gets == [("/redfish/v1/Systems/1", {"$expand": "."})]
    api(client, token, "ilo-01", path="/redfish/v1/Chassis")
    assert len(FakeRedfish.instances) == 1  # session reused
    client.post("/lock", data={"csrf": admin})
    assert rf.logged_out


class FakeSessionlessBmc(FakeRedfish):
    def login(self, auth):  # python-ilorest-library, for any auth, when the root lists no sessions
        raise Exception("Cannot locate the login url. Is this a Rest or Redfish server?")


def test_redfish_without_session_service_uses_basic_auth(client, admin, monkeypatch, mock_api):
    import redfish
    monkeypatch.setattr(redfish, "RedfishClient", FakeSessionlessBmc)
    add_device(client, admin, id="bmc-01", name="BMC", host="10.2.0.11", device_type="redfish_bmc",
               protocols=["https"], username="ro", password="BmcPass-123")
    mock_api.handler = lambda req: httpx.Response(200, json={"Members@odata.count": 1})
    body = api(client, new_token(client, admin), "bmc-01", path="/redfish/v1/Systems")
    assert body["success"]
    sent = mock_api.requests[-1]
    assert str(sent.url) == "https://10.2.0.11/redfish/v1/Systems"
    assert sent.headers["authorization"].startswith("Basic ")


class FakeAosCx:
    instances = []

    def __init__(self, ip, api):
        self.ip, self.api, self.opened, self.closed, self.requests = ip, api, None, False, []
        self.s = type("S", (), {"cookies": {"id": "cx-session-cookie"}})()
        FakeAosCx.instances.append(self)

    def open(self, username, password): self.opened = (username, password)
    def close(self): self.closed = True

    def request(self, op, path, params=None):
        self.requests.append((op, path, params))
        return type("R", (), {"status_code": 200, "headers": {"content-type": "application/json"},
                              "text": json.dumps({"platform_name": "10000"})})()


def test_aruba_cx_via_pyaoscx(client, admin, monkeypatch):
    import pyaoscx.session
    monkeypatch.setattr(pyaoscx.session, "Session", FakeAosCx)
    add_device(client, admin, id="cx-01", name="CX", host="10.0.0.1", device_type="aruba_cx",
               protocols=["https"], base_url="https://10.0.0.1/rest/v10.09", username="ro", password="CxPass-123")
    token = new_token(client, admin)
    body = api(client, token, "cx-01", path="/system", params={"depth": 1})
    s = FakeAosCx.instances[-1]
    assert body["body"]["platform_name"] == "10000"
    api(client, token, "cx-01", path="/system/interfaces/1%2F1%2F1/lldp_neighbors", params={"depth": 2})
    assert s.requests[-1] == ("GET", "system/interfaces/1%2F1%2F1/lldp_neighbors", {"depth": 2})
    assert (s.ip, s.api, s.opened) == ("10.0.0.1", "10.09", ("ro", "CxPass-123"))
    assert s.requests[0] == ("GET", "system", {"depth": 1})
    client.post("/lock", data={"csrf": admin})
    assert s.closed


class FakeProxmox:
    instances = []

    def __init__(self, **kw):
        import requests

        self.kw, self.paths = kw, []
        self._store = {"session": requests.Session()}
        FakeProxmox.instances.append(self)

    def get(self, path, **params):
        self.paths.append((path, params))
        return [{"node": "pve01", "status": "online"}]


def test_proxmox_via_proxmoxer_token(client, admin, monkeypatch):
    import proxmoxer
    monkeypatch.setattr(proxmoxer, "ProxmoxAPI", FakeProxmox)
    add_device(client, admin, id="pve", name="PVE", host="pve.example.org", device_type="proxmox",
               protocols=["https"], base_url="https://pve.example.org:8006", api_token="ro@pve!agent=0000-1111")
    token = new_token(client, admin)
    body = api(client, token, "pve", path="/api2/json/nodes", params={"type": "node"})
    p = FakeProxmox.instances[-1]
    assert body["body"] == {"data": [{"node": "pve01", "status": "online"}]}
    assert p.kw["user"] == "ro@pve" and p.kw["token_name"] == "agent" and p.kw["token_value"] == "0000-1111"
    assert p.kw["port"] == 8006 and p.kw["verify_ssl"] is False
    assert p.paths == [("/nodes", {"type": "node"})]
    adapter = p._store["session"].get_adapter("https://pve.example.org:8006/api2/json/nodes")
    assert type(adapter).__name__ == "PinnedAdapter"


# --- vSphere ----------------------------------------------------------------------------------

def test_vsphere_query(client, admin, app, monkeypatch):
    add_device(client, admin, id="vc01", name="vCenter", host="vc01.example.org", device_type="vcenter",
               protocols=["https", "vsphere"], username="ro@vsphere.local", password="VcPass-777")
    token = new_token(client, admin)
    gw = app.state.vsphere
    calls = {}
    monkeypatch.setattr(gw, "_si", lambda *a, **k: "si")

    def retrieve(si, obj_type, props, moref, limit):
        from pyVmomi import vim
        calls.update(type=obj_type.__name__, props=props, limit=limit)
        hw = vim.host.HardwareInfo(memorySize=512, systemInfo=vim.host.SystemInfo(vendor="HPE", model="DL380"))
        return [{"moref": "host-1", "type": "HostSystem", "missing": [],
                 "properties": {"name": "esx01", "summary.hardware": hw, "datastore": [vim.Datastore("ds-9")]}}]

    monkeypatch.setattr(gw, "_retrieve", retrieve)
    body = client.post("/api/devices/vc01/vsphere/query", headers=bearer(token),
                       json={"type": "HostSystem", "properties": ["name", "summary.hardware", "datastore"],
                             "limit": 10}).json()
    props = body["objects"][0]["properties"]
    assert body["success"] and props["name"] == "esx01"
    assert props["summary.hardware"]["systemInfo"]["model"] == "DL380"
    assert props["datastore"] == ["Datastore:ds-9"]
    assert calls == {"type": "vim.HostSystem", "props": ["name", "summary.hardware", "datastore"], "limit": 10}
    for bad in ({"type": "ServiceInstance", "properties": ["content"]},
                {"type": "HostSystem", "properties": ["name; rm"]},
                {"type": "__import__", "properties": ["name"]}):
        assert client.post("/api/devices/vc01/vsphere/query", json=bad, headers=bearer(token)).status_code == 422


def test_esxi_defaults_to_vsphere(client, admin):
    add_device(client, admin, id="esx01", name="ESXi 1", host="10.4.0.11", device_type="esxi",
               username="ro", password="EsxPass-123")
    token = new_token(client, admin)
    d = client.get("/api/devices/esx01", headers=bearer(token)).json()
    assert d["protocols"] == ["vsphere"] and d["base_url"] == "https://10.4.0.11"


def test_transcript_tidy_removes_automation_artefacts():
    from app.ssh import tidy
    raw = ("Banner line\r\n\r\nmore banner\r\nsw1# \r\n\r\nsw1# \r\n\r\nsw1# show vlan\r\n\r\n"
           "VLAN 10 users\r\n\r\nVLAN 20 servers\r\nsw1# copy x\r\nProceed? [y/n] ^@y\r\ndone\r\nsw1# ")
    assert tidy(raw) == ("Banner line\n\nmore banner\nsw1# show vlan\nVLAN 10 users\n\nVLAN 20 servers\n"
                          "sw1# copy x\nProceed? [y/n] y\ndone\nsw1# ")


def test_prompt_pattern_follows_mode_changes_but_not_hostnames_in_output():
    import re
    conn = type("C", (), {"base_prompt": "core-rtr-01"})()
    pattern = re.compile(ssh_mod._prompt_pattern(conn))
    for prompt in ("core-rtr-01>", "core-rtr-01#", "core-rtr-01(config)#", "out\r\ncore-rtr-01# "):
        assert pattern.search(prompt), prompt
    for text in ("hostname core-rtr-01\n", "core-rtr-01# show run\nhostname core-rtr-01\n!"):
        assert not pattern.search(text), text
    shell = re.compile(ssh_mod._prompt_pattern(type("C", (), {"base_prompt": "gw-3fa9c1"})()))
    assert shell.search("x\ngw-3fa9c1$ ") and not shell.search("gw-shell$ fake\n")


def test_cli_rejection_is_reported(client, admin, monkeypatch):
    class Rejecting(FakeNetmiko):
        def send_command(self, cmd, **kw):
            super().send_command(cmd, **kw)
            return "                ^\n% Invalid input detected at '^' marker.\n"
    monkeypatch.setattr(netmiko, "ConnectHandler", Rejecting)
    add_device(client, admin, id="rtr-01", name="Router", host="10.0.0.254", device_type="cisco_ios",
               username="ro", password="IosPass-123", host_key=HOST_KEY)
    body = run(client, new_token(client, admin), "rtr-01", command="show vresion")
    assert body["success"] is False and body["error_type"] == "cli_error"
    assert "Invalid input" in body["error"] and "Invalid input" in body["output"]
