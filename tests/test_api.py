"""Admin flow, agent authentication, device restriction and secret non-disclosure."""

from fastapi.testclient import TestClient

from app.server import create_app

from .conftest import PASSPHRASE, add_device, bearer, make_settings, new_token

HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def register_sample(client, csrf):
    add_device(client, csrf, id="core-sw-01", name="Core switch 1", host="10.0.0.1", device_type="aruba_cx",
               protocols=["ssh", "https"], username="ro", password="SwitchPass-123", host_key=HOST_KEY)
    add_device(client, csrf, id="netbox", name="NetBox", host="netbox.example.org", device_type="netbox",
               protocols=["https"], api_token="nb-token-abcdef123456")


def test_locked_gateway_refuses_agents(client):
    assert client.get("/api/status").json() == {"initialized": False, "locked": True,
                                                "token_valid": None, "token_expires_at": None}
    assert client.get("/api/devices", headers=bearer("x")).status_code == 503


def test_setup_redirects_and_admin_requires_session(client):
    r = client.get("/admin/devices", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/setup"


def test_agent_lists_devices_without_secrets(client, admin):
    register_sample(client, admin)
    token = new_token(client, admin)
    r = client.get("/api/devices", headers=bearer(token))
    assert r.status_code == 200
    ids = {d["id"]: d for d in r.json()}
    assert ids["core-sw-01"]["protocols"] == ["ssh", "https"]
    detail = client.get("/api/devices/core-sw-01", headers=bearer(token)).json()
    assert detail["platform"] == "aruba_aoscx" and detail["base_url"] == "https://10.0.0.1"
    for text in (r.text, client.get("/api/devices/netbox", headers=bearer(token)).text, str(detail)):
        assert "SwitchPass-123" not in text and "nb-token-abcdef123456" not in text
        assert "secrets" not in text and "password" not in text.lower()


def test_admin_edit_page_never_echoes_secrets(client, admin):
    register_sample(client, admin)
    page = client.get("/admin/devices/core-sw-01/edit").text
    assert "SwitchPass-123" not in page and "stored" in page


def test_bad_and_missing_tokens(client, admin):
    assert client.get("/api/devices").status_code == 401
    assert client.get("/api/devices", headers=bearer("cgw_bogus")).status_code == 401
    assert client.get("/api/status", headers=bearer("cgw_bogus")).json()["token_valid"] is False


def test_device_restricted_token(client, admin):
    register_sample(client, admin)
    token = new_token(client, admin, device_ids=["netbox"])
    assert [d["id"] for d in client.get("/api/devices", headers=bearer(token)).json()] == ["netbox"]
    assert client.get("/api/devices/core-sw-01", headers=bearer(token)).status_code == 404
    r = client.post("/api/devices/core-sw-01/execute", json={"command": "show version"}, headers=bearer(token))
    assert r.status_code == 404


def test_disabled_device_hidden(client, admin):
    add_device(client, admin, id="old", name="Old", host="10.9.9.9", device_type="linux", protocols=["ssh"])
    client.post("/admin/devices/old", data={"csrf": admin, "name": "Old", "host": "10.9.9.9",
                                            "device_type": "linux", "protocols": ["ssh"]})  # enabled unticked
    token = new_token(client, admin)
    assert client.get("/api/devices", headers=bearer(token)).json() == []


def test_wrong_protocol_rejected(client, admin):
    register_sample(client, admin)
    token = new_token(client, admin)
    r = client.post("/api/devices/netbox/execute", json={"command": "ls"}, headers=bearer(token))
    assert r.status_code == 400


def test_multiline_command_rejected(client, admin):
    register_sample(client, admin)
    token = new_token(client, admin)
    r = client.post("/api/devices/core-sw-01/execute", json={"command": "show ver\nconfigure"},
                    headers=bearer(token))
    assert r.status_code == 422


def test_agent_token_cannot_use_admin(client, admin):
    token = new_token(client, admin)
    client.cookies.clear()
    r = client.get("/admin/tokens", headers=bearer(token), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/unlock?next=%2Fadmin%2F")
    r = client.post("/admin/tokens", data={"name": "x"}, headers=bearer(token), follow_redirects=False)
    assert r.status_code == 303


def test_admin_post_requires_csrf(client, admin):
    r = client.post("/admin/tokens", data={"name": "x"}, follow_redirects=False)
    assert r.status_code == 403


def test_cross_origin_post_refused(client):
    r = client.post("/setup", data={"passphrase": PASSPHRASE, "confirm": PASSPHRASE},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert client.get("/api/status").json()["initialized"] is False


def test_lock_invalidates_tokens_and_unlock_does_not_revive(client, admin):
    token = new_token(client, admin)
    assert client.get("/api/devices", headers=bearer(token)).status_code == 200
    client.post("/lock", data={"csrf": admin})
    assert client.get("/api/devices", headers=bearer(token)).status_code == 503
    client.post("/unlock", data={"passphrase": PASSPHRASE})
    assert client.get("/api/devices", headers=bearer(token)).status_code == 401


def test_restart_starts_locked(tmp_path, client, admin):
    token = new_token(client, admin)
    with TestClient(create_app(make_settings(tmp_path))) as fresh:
        assert fresh.get("/api/status").json()["locked"] is True
        assert fresh.get("/api/devices", headers=bearer(token)).status_code == 503


def test_unlock_wrong_passphrase_is_audited(client, admin):
    client.post("/lock", data={"csrf": admin})
    r = client.post("/unlock", data={"passphrase": "definitely wrong"})
    assert r.status_code == 401
    client.post("/unlock", data={"passphrase": PASSPHRASE})
    assert "bad_passphrase" in client.get("/admin/audit").text


def test_unknown_host_header_refused(client):
    assert client.get("/api/status", headers={"Host": "attacker.example"}).status_code == 400


def test_device_validation(client, admin):
    bad = [
        dict(id="Bad ID", name="x", host="h", device_type="linux"),
        dict(id="sw", name="x", host="h", device_type="switch", protocols=["ssh"]),  # no platform
        dict(id="nb", name="x", host="h", device_type="netbox", protocols=["ssh"]),  # unsupported protocol
        dict(id="gh", name="x", host="h", device_type="generic_https", base_url="http://h"),
    ]
    for fields in bad:
        r = client.post("/admin/devices", data={"csrf": admin, **fields}, follow_redirects=False)
        assert r.status_code == 400, fields


def test_windows_and_cisco_types(client, admin):
    add_device(client, admin, id="hv-01", name="Hyper-V 1", host="10.3.0.5", device_type="hyperv",
               protocols=["winrm"], username="CORP\\svc-ro", password="HvPass-12345")
    add_device(client, admin, id="rtr-01", name="Edge router", host="10.0.0.254", device_type="cisco_ios",
               username="ro", password="IosPass-123")
    token = new_token(client, admin)
    hv = client.get("/api/devices/hv-01", headers=bearer(token)).json()
    assert hv["protocols"] == ["winrm"] and hv["winrm_port"] == 5985
    rtr = client.get("/api/devices/rtr-01", headers=bearer(token)).json()
    assert rtr["protocols"] == ["ssh"] and rtr["platform"] == "cisco_ios"
