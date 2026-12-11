"""govc through the gateway: policy, credentials kept out of reach, the console, and the device flag."""

import json
import sys
import time

import pytest
from fastapi.testclient import TestClient

from app import govc
from app.server import create_app

from .conftest import PASSPHRASE, add_device, bearer, csrf_of, make_settings, new_token

FAKE_GOVC = r'''#!{python}
import json, os, sys, time
args = sys.argv[1:]
cmd = args[0] if args else ""
if cmd == "about.cert":  # a careless tool that prints its password
    print("password is", os.environ.get("GOVC_PASSWORD"))
elif cmd == "events" and "-sleep" in args:
    print("waiting", flush=True); time.sleep(30)
elif cmd == "tasks":
    print("no tasks"); sys.exit(3)
elif cmd == "datacenter.info":  # the certificate changed after the console was opened
    print('govc: Post "https://vc.lab/sdk": host "vc.lab:443" thumbprint does not match "AB:AB"'); sys.exit(1)
else:
    print(json.dumps({{"args": args, "url": os.environ.get("GOVC_URL"), "user": os.environ.get("GOVC_USERNAME"),
                      "has_password": bool(os.environ.get("GOVC_PASSWORD")),
                      "insecure": os.environ.get("GOVC_INSECURE"), "home": os.environ.get("GOVMOMI_HOME"),
                      "known_hosts": open(os.environ["GOVC_TLS_KNOWN_HOSTS"]).read()
                                     if os.environ.get("GOVC_TLS_KNOWN_HOSTS") else None,
                      "cwd": os.getcwd()}}))
'''


@pytest.fixture
def fake_govc(tmp_path):
    path = tmp_path / "govc"
    path.write_text(FAKE_GOVC.format(python=sys.executable))
    path.chmod(0o755)
    return str(path)


PIN = ":".join(["AB"] * 32)


@pytest.fixture
def gw(tmp_path, fake_govc, monkeypatch):
    from app.tls import Pinning

    # no vCenter to connect to: the certificate check before govc runs "learns" this fingerprint
    monkeypatch.setattr(Pinning, "pin_now", lambda self, device, ep, timeout=15: self.store(device["id"], ep, PIN))
    with TestClient(create_app(make_settings(tmp_path, govc_path=fake_govc))) as c:
        r = c.post("/setup", data={"passphrase": PASSPHRASE, "confirm": PASSPHRASE})
        assert r.status_code == 200
        c.csrf = csrf_of(c)
        yield c


def vcenter(client, *, write=False, device_id="vc01"):
    fields = dict(id=device_id, name="vCenter", host="vc.lab", device_type="vcenter", protocols=["govc"],
                  username="ro@vsphere.local", password="VcPass-123!")
    if write:
        fields["allow_changes"] = "on"
    add_device(client, client.csrf, **fields)
    return new_token(client, client.csrf, name="vmware-agent")


def run(client, token, command, device="vc01", **kw):
    r = client.post(f"/api/devices/{device}/execute", json={"protocol": "govc", "command": command, **kw},
                    headers=bearer(token))
    assert r.status_code == 200, r.text
    return r.json()


# --- policy ------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "env", "env GOVC_PASSWORD", "session.login -issue", "session.ls", "vm.console -h", "datastore.download x /tmp/x",
    "import.ova ./x.ova", "export.ovf -vm x /tmp", "guest.download -vm x a b", "about -u https://evil.example",
    "ls --u=https://evil.example", "about -k", "about -debug", "about -persist-session=false",
    "vm.change -vm x -f guestinfo.x=/etc/passwd", "object.collect -R /etc/passwd", "-u x ls",
])
def test_policy_always_refuses(line):
    with pytest.raises(govc.Refused):
        govc.check(govc.parse(line), allow_changes=True)


def test_policy_read_only_and_changes():
    for line in ["about", "ls /", "find / -type m", "vm.info -json web01", "host.info", "events -n 5", "tasks",
                 "metric.sample -n 6 host cpu.usage.average", "tags.ls", "library.ls", "object.collect -json vm-1",
                 "datastore.tail -n 20 vmware.log", "govc vm.ip web01", "vm.info -vm.ipath x --", "metric.sample -n -1 x"]:
        govc.check(govc.parse(line), allow_changes=False)
    for line in ["vm.power -off web01", "snapshot.create -vm web01 s1", "vm.clone -vm a b", "host.esxcli network"]:
        with pytest.raises(govc.Refused, match="read-only"):
            govc.check(govc.parse(line), allow_changes=False)
        govc.check(govc.parse(line), allow_changes=True)
    assert govc.parse("vm.info 'my vm' \"other vm\"") == ["vm.info", "my vm", "other vm"]
    with pytest.raises(govc.Refused, match="parse"):
        govc.parse("vm.info 'unclosed")


# --- through the gateway --------------------------------------------------------------------------

def test_govc_runs_with_credentials_only_in_its_environment(gw):
    token = vcenter(gw)
    body = run(gw, token, "vm.info -json 'my vm' $HOME:x")
    assert body["success"] and body["protocol"] == "govc" and body["mode"] == "govc" and body["exit_code"] == 0
    seen = json.loads(body["output"])
    assert seen["args"] == ["vm.info", "-json", "my vm", "$HOME:x"]  # no shell: quotes, $ and : arrive as typed
    assert seen["url"] == "https://vc.lab" and seen["user"] == "ro@vsphere.local" and seen["has_password"]
    assert seen["home"] == seen["cwd"] and "govc-" in seen["home"]
    # the certificate is pinned: govc verifies, and accepts only the pinned certificate
    assert seen["insecure"] == "false" and seen["known_hosts"] == f"vc.lab:443 {PIN}\n"
    assert run(gw, token, "datacenter.info")["error_type"] == "certificate_mismatch"
    assert f"vc.lab:443 {PIN}" in gw.get("/admin/devices/vc01/edit").text
    assert "VcPass-123!" not in json.dumps(body)
    assert run(gw, token, "about")["session_reused"] is True
    detail = gw.get("/api/devices/vc01", headers=bearer(token)).json()
    assert detail["changes_allowed"] is False and "govc" in detail["protocols"]


def test_govc_refusals_and_read_only_device(gw):
    token = vcenter(gw)
    for command, words in [("env GOVC_PASSWORD", "password"), ("about -u https://evil.example", "-u flag"),
                           ("vm.power -off web01", "read-only")]:
        body = run(gw, token, command)
        assert body["success"] is False and body["error_type"] == "refused" and words in body["error"], body
    audit = gw.get("/admin/audit").text
    assert "govc.execute" in audit and "refused" in audit and "VcPass-123!" not in audit


def test_changes_allowed_device(gw):
    token = vcenter(gw, write=True)
    body = run(gw, token, "vm.power -off web01")
    assert body["success"] and json.loads(body["output"])["args"] == ["vm.power", "-off", "web01"]
    assert gw.get("/api/devices/vc01", headers=bearer(token)).json()["changes_allowed"] is True
    assert run(gw, token, "env")["error_type"] == "refused"  # still never


def test_govc_output_scrubbed_exit_codes_and_timeout(gw):
    token = vcenter(gw)
    leak = run(gw, token, "about.cert")
    assert "VcPass-123!" not in leak["output"] and "********" in leak["output"]
    failed = run(gw, token, "tasks")
    assert failed["success"] is False and failed["error_type"] == "nonzero_exit" and failed["exit_code"] == 3
    start = time.monotonic()
    slow = run(gw, token, "events -sleep", timeout=1)
    assert slow["error_type"] == "timeout" and "waiting" in slow["output"] and time.monotonic() - start < 10
    assert run(gw, token, "about")["success"]  # the console carries on
    transcript = gw.get("/api/devices/vc01/session", headers=bearer(token)).json()["sessions"][0]
    assert transcript["mode"] == "govc" and "govc vc01> about.cert" in transcript["transcript"]
    assert "[exit 3]" in transcript["transcript"] and "VcPass-123!" not in transcript["transcript"]


def test_govc_console_in_the_agent_terminal(gw):
    token = vcenter(gw)
    with gw.websocket_connect("/api/devices/vc01/terminal?protocol=govc&history=true",
                              headers=bearer(token)) as ws:
        text = ""

        def until(needle, limit=300):
            nonlocal text
            for _ in range(limit):
                msg = ws.receive()
                if msg.get("bytes"):
                    text += msg["bytes"].decode()
                if needle in text:
                    return
            raise AssertionError(f"{needle!r} not in {text!r}")

        until("govc vc01> ")
        ws.send_json({"type": "input", "data": "vm.info 'a b'\r"})
        until('"args": ["vm.info", "a b"]')
        ws.send_json({"type": "input", "data": "events -sleep\r"})
        until("waiting")
        ws.send_json({"type": "input", "data": "\x03"})  # Ctrl-C stops govc
        until("^C")
        ws.send_json({"type": "input", "data": "env\r"})
        until("refused:")
        ws.send_json({"type": "input", "data": "help\r"})
        until("govc console")
    assert "VcPass-123!" not in text
    audit = gw.get("/admin/audit").text
    assert "vm.info" in audit and "vmware-agent" in audit


def test_admin_opens_govc_console_and_govc_missing(gw, tmp_path):
    vcenter(gw)
    r = gw.post("/admin/devices/vc01/terminal", data={"csrf": gw.csrf, "protocol": "govc"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/terminal")
    assert "govc" in gw.get("/admin/devices").text

    with TestClient(create_app(make_settings(tmp_path / "other", govc_path=str(tmp_path / "nope")))) as c:
        c.post("/setup", data={"passphrase": PASSPHRASE, "confirm": PASSPHRASE})
        c.csrf = csrf_of(c)
        token = vcenter(c)
        body = run(c, token, "about")
        assert body["error_type"] == "unavailable" and "not installed" in body["error"]


def test_device_test_button_runs_govc(gw):
    vcenter(gw)
    r = gw.post("/admin/devices/vc01/test", data={"csrf": gw.csrf}, headers={"HX-Request": "true"})
    assert "govc about" in r.text and "read-only" in r.text


def test_handoff_link_for_govc_console(gw):
    token = vcenter(gw)
    res = gw.post("/api/devices/vc01/handoff?protocol=govc", headers=bearer(token)).json()
    assert res["success"] and res["mode"] == "govc" and res["terminal_url"].endswith("/terminal")

