"""TLS certificate pinning, against real local HTTPS servers with self-signed certificates."""

import datetime
import json
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from app import tls
from app.server import create_app

from .conftest import PASSPHRASE, add_device, bearer, csrf_of, make_settings, new_token

TOKEN = "root@pam!agent=0f3c9b2a-aaaa-bbbb-cccc-444455556666"


def self_signed(tmp_path, name: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path), tls.fingerprint(cert.public_bytes(serialization.Encoding.DER))


class Device:
    """An HTTPS device (a Proxmox-like API) whose certificate can be swapped, as by an impostor."""

    def __init__(self, tmp_path):
        self.real = self_signed(tmp_path, "real")
        self.impostor = self_signed(tmp_path, "impostor")
        self.seen: list[tuple] = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*self.real[:2])
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def _reply(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                seen.append((self.command, self.path, self.headers.get("Authorization"), body))
                path = self.path.split("?")[0].removeprefix("/api2/json")
                data = {"/version": {"version": "8.3.2"}, "/nodes": [{"node": "pve1"}],
                        "/access/ticket": {"ticket": "PVE:t", "CSRFPreventionToken": "c"}}.get(path, {"ok": True})
                body = json.dumps({"data": data}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_DELETE = _reply

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = self.ctx.wrap_socket(self.server.socket, server_side=True)
        self.server.handle_error = lambda *a: None  # the gateway hanging up on an impostor is expected
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def swap_certificate(self):
        self.ctx.load_cert_chain(*self.impostor[:2])  # new handshakes present the other certificate


@pytest.fixture
def device(tmp_path):
    d = Device(tmp_path)
    yield d
    d.server.shutdown()


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")

    def make(**settings):
        c = TestClient(create_app(make_settings(tmp_path / "gw", **settings)))
        c.__enter__()
        c.post("/setup", data={"passphrase": PASSPHRASE, "confirm": PASSPHRASE})
        c.csrf = csrf_of(c)
        return c
    return make


def drop_connections(gw):
    """Close every open device connection (as an idle timeout would), so the next request connects anew."""
    gw.app.state.http.close_all()
    gw.app.state.ssh.pool.close_all()


def request(gw, token, device_id, path="/api2/json/nodes"):
    r = gw.post(f"/api/devices/{device_id}/request", json={"path": path}, headers=bearer(token))
    assert r.status_code == 200, r.text
    return r.json()


def pvesh(gw, token, command, device_id="pve"):
    r = gw.post(f"/api/devices/{device_id}/execute", json={"protocol": "pvesh", "command": command},
                headers=bearer(token))
    assert r.status_code == 200, r.text
    return r.json()


def register(gw, device, protocols=("https", "pvesh"), **extra):
    fields = dict(id="pve", name="PVE", host="127.0.0.1", device_type="proxmox", protocols=list(protocols),
                  base_url=f"https://127.0.0.1:{device.port}", api_token=TOKEN, **extra)
    add_device(gw, gw.csrf, **fields)
    return fields


def test_pins_on_first_use_then_refuses_another_certificate(gateway, device):
    gw = gateway()
    fields = register(gw, device)
    token = new_token(gw, gw.csrf)
    ep, real_fp, impostor_fp = f"127.0.0.1:{device.port}", device.real[2], device.impostor[2]

    assert request(gw, token, "pve")["success"]
    assert f"{ep} {real_fp}" in gw.get("/admin/devices/pve/edit").text
    assert "tls.certificate.pinned" in gw.get("/admin/audit").text
    assert gw.get("/api/devices/pve", headers=bearer(token)).json()["tls_certificates_pinned"] == [ep]
    assert pvesh(gw, token, "ls /nodes")["output"] == "pve1\n"  # the pvesh API runner shares the pin
    calls = len(device.seen)

    device.swap_certificate()
    drop_connections(gw)
    body = request(gw, token, "pve")
    assert body["success"] is False and body["error_type"] == "certificate_mismatch"
    assert tls.MARKER in body["error"] and real_fp in body["error"] and impostor_fp in body["error"]
    denied = pvesh(gw, token, "get /version")
    assert denied["error_type"] == "certificate_mismatch"
    assert len(device.seen) == calls  # the impostor never received a request (nor the token)

    # an administrator accepts the new certificate by clearing the pin
    r = gw.post("/admin/devices/pve", data={**fields, "csrf": gw.csrf, "enabled": "on", "tls_pins": ""},
                follow_redirects=False)
    assert r.status_code == 303
    assert request(gw, token, "pve")["success"]
    assert f"{ep} {impostor_fp}" in gw.get("/admin/devices/pve/edit").text


def test_preset_pin_and_test_button(gateway, device):
    gw = gateway()
    wrong = ":".join(["AB"] * 32)
    register(gw, device, protocols=("https",), tls_pins=f"127.0.0.1:{device.port} {wrong.lower().replace(':', '')}")
    token = new_token(gw, gw.csrf)
    assert request(gw, token, "pve")["error_type"] == "certificate_mismatch"  # pasted pin is normalised
    assert device.seen == []
    page = gw.post("/admin/devices/pve/test", data={"csrf": gw.csrf}, headers={"HX-Request": "true"}).text
    assert "TLS certificate has changed" in page and f"pinned, SHA-256 {wrong}" in page


def test_govc_gets_the_pin(gateway, device, tmp_path):
    seen = tmp_path / "env.json"
    fake = tmp_path / "govc"
    fake.write_text("#!/bin/sh\ncat \"$GOVC_TLS_KNOWN_HOSTS\" > " + str(seen) + "\necho \"$GOVC_INSECURE\" >> "
                    + str(seen) + "\n")
    fake.chmod(0o755)
    gw = gateway(govc_path=str(fake))
    add_device(gw, gw.csrf, id="vc", name="vc", host="127.0.0.1", device_type="vcenter", protocols=["govc"],
               base_url=f"https://127.0.0.1:{device.port}", username="u", password="p-123456")
    token = new_token(gw, gw.csrf)
    r = gw.post("/api/devices/vc/execute", json={"protocol": "govc", "command": "about"}, headers=bearer(token))
    assert r.json()["success"], r.text
    assert seen.read_text() == f"127.0.0.1:{device.port} {device.real[2]}\nfalse\n"
    device.swap_certificate()
    drop_connections(gw)
    r = gw.post("/api/devices/vc/execute", json={"protocol": "govc", "command": "about"}, headers=bearer(token))
    assert r.json()["error_type"] == "certificate_mismatch", r.text


def test_verify_tls_uses_cas_and_pins_nothing(gateway, device):
    gw = gateway(verify_tls=True)
    register(gw, device, protocols=("https",))
    token = new_token(gw, gw.csrf)
    body = request(gw, token, "pve")
    assert body["success"] is False and body["error_type"] == "connection_error"  # self-signed: not trusted
    assert "tls.certificate.pinned" not in gw.get("/admin/audit").text and device.seen == []


def test_pin_field_validation(client, admin):
    assert tls.validate_pins("") is None
    fp = tls.validate_pins("pve:8006 " + "ab" * 32)
    assert fp == "pve:8006 " + ":".join(["AB"] * 32)
    assert tls.validate_pins("[fe80::1]:443 SHA256:" + "0" * 64).startswith("[fe80::1]:443 00:")
    for bad in ("pve 00", "pve:8006 xyz", "pve:8006", "a b:1 " + "0" * 64):
        with pytest.raises(ValueError):
            tls.validate_pins(bad)
    r = client.post("/admin/devices", data={"csrf": admin, "id": "x", "name": "x", "host": "h",
                                            "device_type": "generic_https", "protocols": ["https"],
                                            "tls_pins": "h:443 nope"})
    assert r.status_code == 400 and "Pinned TLS certificates" in r.text
    assert re.search(r"tls_pins", client.get("/admin/devices/new").text)


@pytest.mark.parametrize("kind", ["proxmox_password", "aruba_cx"])
def test_library_logins_are_pinned(gateway, device, kind):
    """proxmoxer's password login and pyaoscx's login make their own requests: those are pinned too."""
    gw = gateway()
    if kind == "proxmox_password":
        fields = dict(device_type="proxmox", base_url=f"https://127.0.0.1:{device.port}")
    else:
        fields = dict(device_type="aruba_cx", base_url=f"https://127.0.0.1:{device.port}/rest/v10.09",
                      platform="aruba_aoscx")
    add_device(gw, gw.csrf, id="dev", name="dev", host="127.0.0.1", protocols=["https"], username="admin",
               password="Login-Pass-1", **fields)
    token = new_token(gw, gw.csrf)
    request(gw, token, "dev", "/nodes" if kind == "proxmox_password" else "/system")
    assert any("Login-Pass-1" in entry[3] for entry in device.seen)  # logged in, over the pinned connection
    assert "tls.certificate.pinned" in gw.get("/admin/audit").text
    device.swap_certificate()
    drop_connections(gw)
    device.seen.clear()
    body = request(gw, token, "dev", "/nodes" if kind == "proxmox_password" else "/system")
    assert body["success"] is False and body["error_type"] == "certificate_mismatch", body
    assert device.seen == []  # the password never went to the impostor
