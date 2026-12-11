import re

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.server import create_app

PASSPHRASE = "correct horse battery staple"


def make_settings(tmp_path, **kw) -> Settings:
    base = dict(data_dir=tmp_path, allowed_hosts=["testserver"], kdf_strength="min")
    base.update(kw)
    return Settings(**base)


class MockApi:
    """Records requests and dispatches to per-test handler functions."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.handler = lambda req: httpx.Response(404)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


@pytest.fixture
def mock_api():
    return MockApi()


@pytest.fixture
def app(tmp_path, mock_api):
    return create_app(make_settings(tmp_path), http_transport=httpx.MockTransport(mock_api))


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


def csrf_of(client) -> str:
    page = client.get("/admin/tokens").text
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


@pytest.fixture
def admin(client):
    """An initialized, unlocked gateway with an admin session; returns the CSRF token."""
    r = client.post("/setup", data={"passphrase": PASSPHRASE, "confirm": PASSPHRASE})
    assert r.status_code == 200, r.text  # followed redirect to device list
    return csrf_of(client)


def add_device(client, csrf, **fields):
    data = {"csrf": csrf, "enabled": "on", **fields}
    r = client.post("/admin/devices", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text
    return data


def new_token(client, csrf, name="agent", device_ids=None, ttl=60) -> str:
    r = client.post("/admin/tokens", data={"csrf": csrf, "name": name, "ttl_minutes": ttl,
                                           "device_ids": device_ids or []})
    return re.search(r"GATEWAY_TOKEN=(cgw_[A-Za-z0-9_-]+)", r.text).group(1)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
