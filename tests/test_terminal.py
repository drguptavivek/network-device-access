"""Terminals: the browser (watch-only until Take over) and the agent's own (cgw term), plus hand-off links."""

import threading
import time

import netmiko
import pytest
from starlette.websockets import WebSocketDisconnect

from app.devices import StreamMasker

from .conftest import add_device, bearer, new_token
from .test_api import HOST_KEY
from .test_execution import FakeNetmiko, run

ORIGIN = {"origin": "http://testserver"}


class FakeShellChannel:
    """The raw SSH channel under Netmiko: echoes keystrokes and answers each line."""

    def __init__(self):
        self.closed, self.sent, self.sizes = False, [], []
        self._out, self._lock = bytearray(), threading.Lock()

    def emit(self, data: bytes):
        with self._lock:
            self._out += data

    def recv_ready(self):
        with self._lock:
            return bool(self._out)

    def recv(self, n):
        with self._lock:
            data, self._out[:] = bytes(self._out[:n]), self._out[n:]
            return data

    def exit_status_ready(self):
        return self.closed

    def sendall(self, data: bytes):
        self.sent.append(data)
        for line in data.split(b"\r")[:-1]:
            self.emit(line + b"\r\nreply to " + line + b"\r\ncore-sw-01# ")

    def resize_pty(self, width, height):
        self.sizes.append((width, height))


class TerminalNetmiko(FakeNetmiko):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.remote_conn = FakeShellChannel()


@pytest.fixture
def switch(client, admin, monkeypatch):
    monkeypatch.setattr(netmiko, "ConnectHandler", TerminalNetmiko)
    add_device(client, admin, id="core-sw-01", name="Core", host="10.0.0.1", device_type="aruba_cx",
               username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    return new_token(client, admin, name="vlan-audit")


def receive_until(ws, predicate, limit=200):
    """Collect frames until `predicate(text_so_far, status)` holds; returns (text, last status)."""
    text, status = "", None
    for _ in range(limit):
        msg = ws.receive()
        if msg.get("bytes"):
            text += msg["bytes"].decode()
        elif msg.get("text"):
            import json
            status = json.loads(msg["text"])
        if predicate(text, status):
            return text, status
    raise AssertionError(f"not seen; got {text!r} {status!r}")


def wait_for(condition, seconds=5):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def test_browser_watches_then_takes_over_and_hands_back(client, app, switch):
    run(client, switch, "core-sw-01", command="show vlan")
    sid = next(s.sid for _, s in app.state.ssh.pool.all())
    session = next(s for _, s in app.state.ssh.pool.all())
    chan = FakeNetmiko.instances[-1].remote_conn
    page = client.get(f"/admin/sessions/{sid}/terminal")
    assert "Take over" in page.text and "read-only" in page.text
    assert "style-src 'self' 'unsafe-inline'" in page.headers["content-security-policy"]

    with client.websocket_connect(f"/admin/sessions/{sid}/ws", headers=ORIGIN) as ws:
        text, status = receive_until(ws, lambda t, s: s and s["state"] == "watching")
        assert "show vlan" in text  # history so far
        ws.send_json({"type": "input", "data": "ignored\r"})  # watch-only: goes nowhere
        ws.send_json({"type": "resize", "cols": 120, "rows": 40})
        # the agent keeps working while the administrator watches, and the browser sees it live
        assert run(client, switch, "core-sw-01", command="show clock")["success"]
        receive_until(ws, lambda t, s: "show clock" in t)
        assert chan.sent == [] and session.human_control is False

        ws.send_json({"type": "takeover"})
        receive_until(ws, lambda t, s: s and s["state"] == "control")
        assert session.human_control and chan.sizes == [(120, 40)]
        refused = run(client, switch, "core-sw-01", command="show vlan")
        assert refused["success"] is False and refused["error_type"] == "human_in_control"
        listing = client.get("/api/devices/core-sw-01/session", headers=bearer(switch)).json()["sessions"][0]
        assert listing["human_in_control"] is True

        ws.send_json({"type": "input", "data": "show ip route\r"})
        receive_until(ws, lambda t, s: "reply to show ip route" in t)
        assert chan.sent == [b"show ip route\r"]
        assert "reply to show ip route" in session.transcript.raw_text()  # recorded

        ws.send_json({"type": "handback"})
        receive_until(ws, lambda t, s: s and s["state"] == "watching" and "Handed back" in s["message"])
    wait_for(lambda: not session.lock.locked())
    assert session.human_control is False
    assert run(client, switch, "core-sw-01", command="show vlan")["success"]
    audit = client.get("/admin/audit").text
    assert "ssh.session.takeover" in audit and "ssh.session.handback" in audit


def test_browser_disconnect_while_in_control_hands_back(client, app, switch):
    run(client, switch, "core-sw-01", command="show vlan")
    sid, session = next((s.sid, s) for _, s in app.state.ssh.pool.all())
    with client.websocket_connect(f"/admin/sessions/{sid}/ws", headers=ORIGIN) as ws:
        ws.send_json({"type": "takeover"})
        receive_until(ws, lambda t, s: s and s["state"] == "control")
    wait_for(lambda: not session.human_control and not session.lock.locked())


@pytest.mark.parametrize("headers", [{"origin": "http://evil.example"}, {}])
def test_browser_ws_rejects_other_origins(client, app, switch, headers):
    run(client, switch, "core-sw-01", command="show vlan")
    sid = next(s.sid for _, s in app.state.ssh.pool.all())
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(f"/admin/sessions/{sid}/ws", headers=headers) as ws:
            ws.receive()
    assert exc.value.code == 4403


def test_browser_ws_requires_admin_session(client, app, switch):
    run(client, switch, "core-sw-01", command="show vlan")
    sid = next(s.sid for _, s in app.state.ssh.pool.all())
    client.cookies.clear()
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(f"/admin/sessions/{sid}/ws", headers=ORIGIN) as ws:
            ws.receive()
    assert exc.value.code == 4403


def test_agent_terminal_masks_audits_and_yields_to_takeover(client, app, switch):
    with client.websocket_connect("/api/devices/core-sw-01/terminal?history=false",
                                  headers=bearer(switch)) as agent_ws:
        receive_until(agent_ws, lambda t, s: s and s["state"] == "control")
        session = next(s for _, s in app.state.ssh.pool.all())
        chan = FakeNetmiko.instances[-1].remote_conn
        assert session.agent_attached and session.mode == "cli"

        agent_ws.send_json({"type": "input", "data": "show users\r"})
        receive_until(agent_ws, lambda t, s: "reply to show users" in t)
        chan.emit(b"user ro password SwitchPa")  # a stored credential split across two reads
        time.sleep(0.15)
        chan.emit(b"ss-123 end\r\n")
        text, _ = receive_until(agent_ws, lambda t, s: "end" in t)
        assert "SwitchPass-123" not in text and "password ********" in text, repr(text)
        assert chan.sent == [b"show users\r"]
        busy = run(client, switch, "core-sw-01", command="show vlan")
        assert busy["error_type"] == "terminal_attached"

        sid = session.sid
        with client.websocket_connect(f"/admin/sessions/{sid}/ws", headers=ORIGIN) as admin_ws:
            receive_until(admin_ws, lambda t, s: s and s["state"] == "watching")
            admin_ws.send_json({"type": "takeover"})
            _, status = receive_until(agent_ws, lambda t, s: s and s["state"] == "human_in_control")
            receive_until(admin_ws, lambda t, s: s and s["state"] == "control")
            assert session.human_control and not session.agent_attached
            # the agent cannot come back while the administrator has control
            with client.websocket_connect("/api/devices/core-sw-01/terminal", headers=bearer(switch)) as again:
                _, status = receive_until(again, lambda t, s: s is not None)
                assert status["state"] == "human_in_control"
            admin_ws.send_json({"type": "handback"})
            receive_until(admin_ws, lambda t, s: s and s["state"] == "watching" and "Handed back" in s["message"])
    audit = client.get("/admin/audit").text
    assert "ssh.terminal.attach" in audit and "ssh.terminal.input" in audit and "show users" in audit
    assert "ssh.terminal.detach" in audit


def test_agent_terminal_auth(client, app, switch, admin):
    add_device(client, admin, id="other-sw", name="Other", host="10.0.0.2", device_type="aruba_cx",
               username="ro", password="OtherPass-123", host_key=HOST_KEY)
    other = new_token(client, admin, name="other", device_ids=["other-sw"])
    for headers, state in [({}, "unauthorized"), (bearer("cgw_wrong"), "unauthorized"),
                           (bearer(other), "rejected")]:
        with client.websocket_connect("/api/devices/core-sw-01/terminal", headers=headers) as ws:
            _, status = receive_until(ws, lambda t, s: s is not None)
            assert status["state"] == state
    with pytest.raises(WebSocketDisconnect) as exc:  # web pages may not use the agent endpoint
        with client.websocket_connect("/api/devices/core-sw-01/terminal",
                                      headers={**bearer(switch), **ORIGIN}) as ws:
            ws.receive()
    assert exc.value.code == 4403


def test_handoff_link_opens_terminal_after_unlock(client, app, switch):
    res = client.post("/api/devices/core-sw-01/handoff", headers=bearer(switch)).json()
    assert res["success"] and res["mode"] == "cli"
    sid = next(s.sid for _, s in app.state.ssh.pool.all())
    assert res["terminal_url"] == f"http://testserver/admin/sessions/{sid}/terminal"
    view = client.get("/api/devices/core-sw-01/session", headers=bearer(switch)).json()["sessions"][0]
    assert view["terminal_url"] == res["terminal_url"]

    client.cookies.clear()  # the user is not signed in: unlock first, then land on the terminal
    path = f"/admin/sessions/{sid}/terminal"
    r = client.get(path, follow_redirects=False)
    assert r.headers["location"] == f"/unlock?next=%2Fadmin%2Fsessions%2F{sid}%2Fterminal"
    assert f'value="{path}"' in client.get(r.headers["location"]).text
    from .conftest import PASSPHRASE
    r = client.post("/unlock", data={"passphrase": PASSPHRASE, "next": path}, follow_redirects=False)
    assert r.headers["location"] == path
    r = client.post("/unlock", data={"passphrase": PASSPHRASE, "next": "//evil.example/x"}, follow_redirects=False)
    assert r.headers["location"] == "/admin/devices"  # no open redirect


def test_admin_opens_own_terminal_from_device_list(client, app, switch, admin):
    r = client.post("/admin/devices/core-sw-01/terminal", data={"csrf": admin}, follow_redirects=False)
    sid = next(s.sid for k, s in app.state.ssh.pool.all() if k[0] == "admin")
    assert r.headers["location"] == f"/admin/sessions/{sid}/terminal"
    assert "core-sw-01" in client.get(r.headers["location"]).text


def test_stream_masker_handles_split_values():
    m = StreamMasker({"password": "Secret-123"})
    first = m.feed(b"pw=Sec")
    assert first == b"pw="  # "Sec" could start the secret: held back
    assert first + m.feed(b"ret-123 ok\r\nsw# ") == b"pw=******** ok\r\nsw# "  # prompt not held
    assert m.feed(b"Secure") + m.flush() == b"Secure"  # a false start is released
    assert StreamMasker({}).feed(b"plain") == b"plain"
