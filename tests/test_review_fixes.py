"""Regressions for the code review: secret masking, expect patterns, session races, terminals that
outlive their token or device, takeover cancellation, pvesh limits and token scope."""

import asyncio
import threading
import time

import netmiko
import pytest

from app import pvesh
from app.console import Refused
from app.devices import scrub_output
from app.ssh import EXPECT_TAIL, SessionPool, SSHExecutor, compile_expect

from .conftest import add_device, bearer, new_token
from .test_api import HOST_KEY
from .test_execution import FakeChannel, FakeClient, FakeNetmiko, linux, run  # noqa: F401 - fixture
from .test_terminal import TerminalNetmiko, receive_until, switch  # noqa: F401 - fixture


# --- secret masking ---------------------------------------------------------------------------

def test_stderr_is_scrubbed(client, linux, monkeypatch):  # noqa: F811
    chan = FakeChannel(b"out LinuxPass-999\n", b"err LinuxPass-999\n", 1)
    monkeypatch.setattr(SSHExecutor, "_paramiko_connect", lambda *a: FakeClient(chan))
    body = run(client, linux, "web-01", command="cat /etc/x 1>&2")
    assert "LinuxPass-999" not in body["output"] and "LinuxPass-999" not in (body["error"] or "")
    assert "err ********" in body["error"]


def test_longer_secret_masked_before_its_prefix():
    assert scrub_output("pw abcd1234 and abcd", {"password": "abcd", "enable_password": "abcd1234"}) \
        == "pw ******** and ********"


# --- expect patterns ------------------------------------------------------------------------------

@pytest.mark.parametrize("pattern", [r"Password:", r"\[y/n\]", r"(yes|no)\?", r"Overwrite.*\?\s*$",
                                     r"[Pp]assword:\s*", r"(\[confirm\])?$", r"x{1,50}"])
def test_expect_accepts_prompt_patterns(pattern):
    compile_expect(pattern)


@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(ab)*c", r"(a|aa)+b", r"(\w)\1", r"(?=x)y", r"a*b*c*d",
                                     r"x{1,1000}", r"(?>a+)b"])
def test_expect_refuses_backtracking_patterns(pattern):
    with pytest.raises(ValueError):
        compile_expect(pattern)


def test_expect_refused_by_api(client, linux):  # noqa: F811
    r = client.post("/api/devices/web-01/execute", json={"command": "x", "shell": True, "expect": "(a+)+$"},
                    headers=bearer(linux))
    assert r.status_code == 422


def test_expect_matches_only_the_tail_quickly():
    """`.*y` against megabytes of output used to take minutes inside Netmiko, holding the GIL."""

    class Conn:
        RETURN = "\n"

        def __init__(self):
            self.chunks = ["cmd\n"] + ["a" * 65536] * 32 + ["\nOK? "]

        def write_channel(self, data): pass
        def read_channel(self): return self.chunks.pop(0) if self.chunks else ""

    ex = SSHExecutor.__new__(SSHExecutor)
    ex.max_bytes = 1_048_576
    start = time.monotonic()
    out = ex._send_expect(Conn(), "cmd", compile_expect(r".*y|OK\? $"), 10)
    assert out.endswith("OK? ") and time.monotonic() - start < 2
    assert EXPECT_TAIL <= 4096


# --- session pool races -----------------------------------------------------------------------------

def _device():
    return {"id": "d", "host": "h", "port": 22, "updated_at": "1"}


class Conn:
    def __init__(self): self.closed = False
    def close(self): self.closed = True


def test_simultaneous_first_calls_share_one_session():
    pool, made = SessionPool(), []

    def connect(_t):
        time.sleep(0.2)  # slow login: both callers arrive while it runs
        made.append(Conn())
        return made[-1]

    got = []

    def worker():
        s, reused = pool.acquire(("o", "d", "exec"), _device(), connect, lambda c: not c.closed, "exec")
        got.append((s, reused))
        time.sleep(0.1)
        pool.release(s)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(made) == 1 and not made[0].closed
    assert sorted(r for _, r in got) == [False, True] and got[0][0] is got[1][0]


def test_reset_waits_for_the_session_in_use():
    pool = SessionPool()
    s1, _ = pool.acquire(("o", "d", "exec"), _device(), lambda t: Conn(), lambda c: not c.closed, "exec")
    done = []

    def resetter():
        s2, reused = pool.acquire(("o", "d", "exec"), _device(), lambda t: Conn(), lambda c: not c.closed,
                                  "exec", reset=True)
        done.append((s2, reused))
        pool.release(s2)

    t = threading.Thread(target=resetter)
    t.start()
    time.sleep(0.2)
    assert not done and not s1.conn.closed  # still in use: not closed under its user
    pool.release(s1)
    t.join(2)
    assert done and done[0][0] is not s1 and done[0][1] is False and s1.conn.closed


def test_stale_device_session_not_closed_while_in_use():
    pool = SessionPool()
    s1, _ = pool.acquire(("o", "d", "exec"), _device(), lambda t: Conn(), lambda c: not c.closed, "exec")
    edited = {**_device(), "updated_at": "2"}
    t = threading.Thread(target=lambda: pool.release(pool.acquire(
        ("o", "d", "exec"), edited, lambda t: Conn(), lambda c: not c.closed, "exec")[0]))
    t.start()
    time.sleep(0.2)
    assert not s1.conn.closed
    pool.release(s1)
    t.join(2)
    assert s1.conn.closed


def test_failed_enable_logs_out(app, monkeypatch):
    class BadEnable(FakeNetmiko):
        def enable(self): raise ValueError("Failed to enter enable mode")

    monkeypatch.setattr(netmiko, "ConnectHandler", BadEnable)
    device = {"id": "r", "host": "h", "port": 22, "host_key": HOST_KEY, "use_enable": True}
    with pytest.raises(ValueError):
        app.state.ssh._netmiko_connect(device, {"password": "p", "enable_password": "e"}, 5, "cisco_ios")
    assert BadEnable.instances[-1].disconnected


# --- terminals and device changes ---------------------------------------------------------------------

def test_attached_terminal_closed_when_device_deleted(client, app, switch, admin):  # noqa: F811
    with client.websocket_connect("/api/devices/core-sw-01/terminal?history=false",
                                  headers=bearer(switch)) as ws:
        receive_until(ws, lambda t, s: s and s["state"] == "control")
        r = client.post("/admin/devices/core-sw-01/delete", data={"csrf": admin})
        assert r.status_code in (200, 303)
        _, status = receive_until(ws, lambda t, s: s and s["state"] in ("closed", "rejected"), limit=400)
    assert app.state.ssh.pool.all() == []


def test_attached_terminal_closed_when_token_revoked_or_expired(client, app, switch, monkeypatch):  # noqa: F811
    with client.websocket_connect("/api/devices/core-sw-01/terminal?history=false",
                                  headers=bearer(switch)) as ws:
        receive_until(ws, lambda t, s: s and s["state"] == "control")
        monkeypatch.setattr(app.state.vault, "authenticate", lambda raw: None)  # as if it expired
        _, status = receive_until(ws, lambda t, s: s and s["state"] == "unauthorized", limit=400)
        assert "expired" in status["message"]


def test_cancelled_takeover_wait_releases_the_lock():
    """The browser tab closes while Take over waits for the agent's command: the lock the waiting thread
    obtains afterwards must be released, or the agent's session hangs for good."""
    from app.server import acquire_lock

    lock = threading.Lock()
    lock.acquire()  # the agent's command is running

    async def scenario():
        task = asyncio.create_task(acquire_lock(lock, 5))
        await asyncio.sleep(0.1)
        task.cancel()
        lock.release()  # the agent's command finishes; the waiting thread gets the lock...
        await asyncio.sleep(0.3)

    asyncio.run(scenario())
    assert lock.acquire(timeout=1)  # ...and gives it back


# --- pvesh --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "create /access/users --userid a@pve --password x",
    "set /access/acl --path / --users a@pve --roles Administrator",
    "set /access/users/a@pve/unlock-tfa", "create /access/domains --realm x --type ldap",
    "create /nodes/pve1/qemu/100/agent/exec --command id", "create /nodes/pve1/qemu/100/monitor --command x",
    "set /nodes/pve1/qemu/100/sendkey --key ret",
])
def test_pvesh_refuses_identity_and_guest_access_even_with_changes(line):
    with pytest.raises(Refused):
        pvesh.check(pvesh.parse(line), allow_changes=True)


@pytest.mark.parametrize("line", [
    "get /nodes/pve1/qemu/100/agent/file-read --file /etc/shadow", "get /nodes/pve1/qemu/100/agent/exec-status",
    "get /cluster/acme/plugins", "get //cluster//acme/plugins/x/", "get /nodes/pve1/storage/pbs/file-restore/list",
])
def test_pvesh_refuses_reads_that_reveal_guest_files_or_credentials(line):
    with pytest.raises(Refused):
        pvesh.check(pvesh.parse(line), allow_changes=False)


def test_pvesh_still_allows_ordinary_work():
    assert pvesh.check(pvesh.parse("get /access/users"), allow_changes=False) == "get"
    assert pvesh.check(pvesh.parse("create /nodes/pve1/qemu/100/status/start"), allow_changes=True) == "create"


# --- token scope ----------------------------------------------------------------------------------------

def test_token_for_deleted_device_is_refused_not_widened(client, admin, app):
    r = client.post("/admin/tokens", data={"csrf": admin, "name": "x", "ttl_minutes": "10",
                                            "device_ids": ["gone-01"]})
    assert r.status_code == 400 and "gone-01" in r.text
    assert app.state.vault.list_tokens() == []


def test_empty_device_list_allows_no_device(app, admin):
    _raw, token = app.state.vault.create_token("x", 10, [])
    assert token.device_ids == frozenset() and not token.allows("any")


# --- first-run setup from another page; data file permissions ----------------------------------------

SETUP = {"passphrase": "correct horse battery staple", "confirm": "correct horse battery staple"}


@pytest.mark.parametrize("headers", [
    {"origin": "null"},                                        # sandboxed iframe or data: page
    {"origin": "http://evil.example"},
    {"origin": "http://testserver:9000"},                      # another local port
    {"sec-fetch-site": "cross-site"},
    {"sec-fetch-site": "same-site"},                           # e.g. 127.0.0.1:9000 posting to :8000
])
def test_setup_refused_from_other_pages(client, app, headers):
    r = client.post("/setup", data=SETUP, headers=headers, follow_redirects=False)
    assert r.status_code == 403
    assert not app.state.vault.initialized


def test_setup_from_own_page_still_works(client, app):
    r = client.post("/setup", data=SETUP, follow_redirects=False,
                    headers={"origin": "http://testserver", "sec-fetch-site": "same-origin"})
    assert r.status_code == 303 and app.state.vault.initialized
    # our pages ask browsers to send their real Origin on form posts (no-referrer would make it "null")
    assert client.get("/setup").headers["referrer-policy"] == "same-origin"


def test_data_files_private_even_in_existing_open_directory(tmp_path):
    import os
    import sqlite3
    import stat

    from app.db import Database

    data = tmp_path / "data"
    data.mkdir(mode=0o755)
    old = sqlite3.connect(data / "gateway.db")  # left world-readable by an earlier version
    old.execute("PRAGMA journal_mode=WAL")
    old.close()
    os.chmod(data / "gateway.db", 0o644)
    os.chmod(data, 0o755)
    db = Database(data / "gateway.db")
    db.set_meta("k", b"v")  # with the connection open, the -wal and -shm files exist
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    assert mode(data) == 0o700
    files = [p for p in data.iterdir() if p.name.startswith("gateway.db")]
    assert {p.name for p in files} >= {"gateway.db", "gateway.db-wal", "gateway.db-shm"}
    assert all(mode(p) == 0o600 for p in files), {p.name: oct(mode(p)) for p in files}
