"""Authenticated, read-only HTTPS API access to registered services.

Each device gets a small client object that logs in with the vendor's own library where a
suitable one exists (HPE pyaoscx, HPE python-ilorest-library, proxmoxer) and with httpx otherwise. Clients are
cached per device (so device sessions are reused) and logged out when the gateway is locked.

The agent supplies only a path and query parameters relative to the registered base URL.
It cannot change the destination host, add authentication headers or follow redirects.
"""

from __future__ import annotations

import json
import re
import threading
import warnings
from typing import Callable
from urllib.parse import urlsplit

import httpx

from .devices import DEVICE_TYPES, scrub_output
from .tls import Pinning, patch_module, using

READ_METHODS = {"GET", "HEAD"}
_BAD_PATH = re.compile(r"[\x00-\x20\x7f\\#]")

warnings.filterwarnings("ignore", message="Unverified HTTPS request")  # verify_tls is a deliberate setting


class ApiAuthError(Exception):
    pass


class RequestRejected(ValueError):
    pass


# --- URL safety ----------------------------------------------------------------------------

def build_url(base_url: str, path: str) -> httpx.URL:
    """Join an agent-supplied path to the registered base URL, refusing anything that escapes it."""
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise RequestRejected("path must be a non-empty string")
    base_url = base_url.rstrip("/")
    base = httpx.URL(base_url)
    if path.startswith(("https://", "http://")):  # e.g. NetBox 'next' links: allowed only on the same base
        if not path.startswith(base_url + "/"):
            raise RequestRejected("Absolute URLs must point to the device's registered base URL")
        path = path[len(base_url):]
    if not path.startswith("/") or path.startswith("//") or _BAD_PATH.search(path):
        raise RequestRejected("path must start with a single '/' and contain no spaces, '\\' or '#'")
    route = path.split("?", 1)[0]
    lowered = route.lower()
    if any(seg in (".", "..") for seg in route.split("/")) or "%2e" in lowered:
        raise RequestRejected("path must not contain dot segments")
    url = httpx.URL(base_url + path)
    if (url.scheme, url.host, url.port) != (base.scheme, base.host, base.port):
        raise RequestRejected("Request would leave the registered destination")
    return url


def validate_params(params) -> dict:
    if params is None:
        return {}
    if not isinstance(params, dict) or len(params) > 100:
        raise RequestRejected("params must be an object with at most 100 keys")
    scalar = (str, int, float, bool)
    for k, v in params.items():
        ok = isinstance(v, scalar) or (isinstance(v, list) and all(isinstance(i, scalar) for i in v))
        if not ok:
            raise RequestRejected(f"param {k!r} must be a scalar or list of scalars")
    return params


def _split(url: httpx.URL, base_url: str, params: dict) -> tuple[str, dict]:
    """Path relative to the base URL, plus query parameters merged from the URL and params."""
    raw = url.raw_path.decode("ascii").split("?", 1)[0]  # keep encodings such as 1%2F1%2F1 intact
    rel = raw[len(urlsplit(base_url).path.rstrip("/")):]
    merged: dict = {}
    for k, v in url.params.multi_items():
        merged.setdefault(k, []).append(v)
    merged = {k: v[0] if len(v) == 1 else v for k, v in merged.items()}
    merged.update(params)
    return rel, merged


def _need(device: dict, secrets: dict, *names: str) -> None:
    values = {"username": device.get("username"), **secrets}
    missing = [n for n in names if not values.get(n)]
    if missing:
        raise ApiAuthError(f"Device has no stored {', '.join(missing)}")


def _response(status: int, headers, text: str, max_bytes: int) -> dict:
    raw = text.encode()
    truncated = len(raw) > max_bytes
    if truncated:
        text = raw[:max_bytes].decode(errors="ignore")
    keep = {k.lower(): v for k, v in dict(headers or {}).items()
            if k.lower() in ("content-type", "content-length", "location", "etag")}
    return {"status_code": status, "headers": keep, "body": text, "truncated": truncated,
            "_json": not truncated}


# --- httpx-based clients ---------------------------------------------------------------------

class HttpxClient:
    """Generic client. Subclasses only differ in how they log in."""

    stateful = False  # True when the session can expire and must be re-established

    def __init__(self, device: dict, secrets: dict, tls: Pinning, timeout: float, max_bytes: int,
                 transport: httpx.BaseTransport | None = None):
        self.device, self.secrets, self.max_bytes = device, secrets, max_bytes
        self.http = httpx.Client(base_url=device["base_url"], verify=tls.url_context(device, device["base_url"]),
                                 follow_redirects=False,
                                 timeout=timeout, transport=transport,
                                 headers={"User-Agent": "credential-gateway/0.1"})
        self.login()

    def login(self) -> None:
        if self.secrets.get("api_token"):
            self.http.headers["Authorization"] = f"Bearer {self.secrets['api_token']}"
        elif self.device.get("username") and self.secrets.get("password"):
            self.http.auth = (self.device["username"], self.secrets["password"])

    def logout(self) -> None:
        pass

    def get(self, method: str, url: httpx.URL, params: dict, timeout: float) -> dict:
        resp = self._send(method, url, params, timeout)
        if resp["status_code"] == 401 and self.stateful:
            self.http.cookies.clear()
            self.login()
            resp = self._send(method, url, params, timeout)
        return resp

    def _send(self, method: str, url: httpx.URL, params: dict, timeout: float) -> dict:
        target = url.copy_merge_params(params) if params else url
        with self.http.stream(method, target, timeout=timeout) as r:
            buf, truncated = bytearray(), False
            for chunk in r.iter_bytes():
                room = self.max_bytes - len(buf)
                if len(chunk) > room:
                    buf += chunk[:room]
                    truncated = True
                    break
                buf += chunk
        result = _response(r.status_code, r.headers, buf.decode(r.encoding or "utf-8", errors="replace"),
                           self.max_bytes)
        result["truncated"] = truncated
        result["_json"] = "json" in r.headers.get("content-type", "") and not truncated
        return result

    def close(self) -> None:
        try:
            self.logout()
        except Exception:  # noqa: BLE001 - best effort
            pass
        self.http.close()

    def session_secrets(self) -> list[str]:
        values = [v for k, v in self.http.headers.items() if k.lower() not in ("user-agent", "accept")]
        return values + list(self.http.cookies.values())


class NetBoxClient(HttpxClient):
    def login(self) -> None:
        _need(self.device, self.secrets, "api_token")
        token = self.secrets["api_token"]
        scheme = "Bearer" if token.startswith("nbt_") else "Token"  # NetBox v2 tokens use Bearer
        self.http.headers.update({"Authorization": f"{scheme} {token}", "Accept": "application/json"})


class UnityClient(HttpxClient):
    def login(self) -> None:
        _need(self.device, self.secrets, "username", "password")
        self.http.auth = (self.device["username"], self.secrets["password"])
        self.http.headers.update({"X-EMC-REST-CLIENT": "true", "Accept": "application/json"})


class VCenterClient(HttpxClient):
    stateful = True

    def login(self) -> None:
        _need(self.device, self.secrets, "username", "password")
        resp = self.http.post("/api/session", auth=(self.device["username"], self.secrets["password"]))
        if resp.status_code >= 400:
            raise ApiAuthError(f"vCenter session creation failed with HTTP {resp.status_code}")
        self.http.headers["vmware-api-session-id"] = resp.json()

    def logout(self) -> None:
        self.http.delete("/api/session")


class PsmClient(HttpxClient):
    stateful = True

    def login(self) -> None:
        _need(self.device, self.secrets, "username", "password")
        resp = self.http.post("/v1/login", json={"username": self.device["username"],
                                                 "password": self.secrets["password"], "tenant": "default"})
        if resp.status_code >= 400:
            raise ApiAuthError(f"Pensando PSM login failed with HTTP {resp.status_code}")


# --- vendor-library clients ------------------------------------------------------------------

class RedfishClient:
    """HPE python-ilorest-library (Redfish): session login/logout handled by the library.
    Works with iLO and with other standard Redfish controllers such as iDRAC."""

    def __init__(self, device: dict, secrets: dict, tls: Pinning, timeout: float, max_bytes: int, **_):
        from redfish import RedfishClient as _Client

        _need(device, secrets, "username", "password")
        self.device, self.secrets, self.max_bytes = device, secrets, max_bytes
        self.rf = _Client(base_url=device["base_url"], username=device["username"], password=secrets["password"],
                          ssl_context=tls.url_context(device, device["base_url"]))
        self.rf.login(auth="session")

    def get(self, method: str, url: httpx.URL, params: dict, timeout: float) -> dict:
        path, query = _split(url, self.device["base_url"], params)
        if method == "HEAD":
            r = self.rf.head(path)
        else:
            r = self.rf.get(path, args=query or None)
            if r.status == 401:  # session expired on the BMC
                self.rf.login(auth="session")
                r = self.rf.get(path, args=query or None)
        headers = r.getheaders() if hasattr(r, "getheaders") else {}
        return _response(r.status, headers, r.text or "", self.max_bytes)

    def close(self) -> None:
        try:
            self.rf.logout()
        except Exception:  # noqa: BLE001
            pass

    def session_secrets(self) -> list[str]:
        key = getattr(self.rf, "session_key", None)
        return [key] if isinstance(key, str) and key else []


def proxmox_api(device: dict, secrets: dict, tls: Pinning, timeout: float):
    """A proxmoxer client for the device: API token (user@realm!tokenid=secret) if stored, else
    username/password (a ticket). Also used by the pvesh console. Returns (api, ssl context): make calls
    `with using(ctx)`, so that a ticket renewal is pinned too."""
    from proxmoxer import ProxmoxAPI
    from proxmoxer.backends import https as proxmoxer_https

    parts = urlsplit(device["base_url"])
    ctx = tls.url_context(device, device["base_url"], 8006)
    patch_module(proxmoxer_https)  # its password login calls requests.post itself
    kwargs = dict(host=parts.hostname, port=parts.port or 8006, verify_ssl=tls.verify_tls, timeout=int(timeout))
    token = secrets.get("api_token")
    if token:
        match = re.fullmatch(r"([^!]+)!([^=]+)=(.+)", token)
        if not match:
            raise ApiAuthError("Proxmox API token must look like user@realm!tokenid=secret")
        kwargs.update(user=match[1], token_name=match[2], token_value=match[3])
    else:
        _need(device, secrets, "username", "password")
        kwargs.update(user=device["username"], password=secrets["password"])
    with using(ctx):
        api = ProxmoxAPI(**kwargs)
    tls.pin_session(api._store["session"], ctx)
    return api, ctx


class ProxmoxClient:
    """proxmoxer: API token (user@realm!tokenid=secret) or username/password ticket."""

    def __init__(self, device: dict, secrets: dict, tls: Pinning, timeout: float, max_bytes: int, **_):
        self.device, self.max_bytes = device, max_bytes
        self.api, self.ctx = proxmox_api(device, secrets, tls, timeout)

    def get(self, method: str, url: httpx.URL, params: dict, timeout: float) -> dict:
        from proxmoxer.core import ResourceException

        path, query = _split(url, self.device["base_url"], params)
        path = re.sub(r"^/api2/json", "", path)  # accept documented PVE paths with or without prefix
        try:
            with using(self.ctx):
                data = self.api.get(path, **query)
            return _response(200, {"content-type": "application/json"}, json.dumps({"data": data}), self.max_bytes)
        except ResourceException as exc:
            body = json.dumps({"errors": exc.errors, "message": exc.status_message, "content": exc.content})
            return _response(exc.status_code, {"content-type": "application/json"}, body, self.max_bytes)

    def close(self) -> None:
        pass

    def session_secrets(self) -> list[str]:
        return []


class AosCxClient:
    """HPE Aruba pyaoscx Session: login/logout to the AOS-CX REST API (few concurrent sessions allowed)."""

    DEFAULT_API = "10.09"

    def __init__(self, device: dict, secrets: dict, tls: Pinning, timeout: float, max_bytes: int, **_):
        from pyaoscx import session as aoscx_session

        _need(device, secrets, "username", "password")
        parts = urlsplit(device["base_url"])
        match = re.search(r"/rest/v(\d+\.\d+)", parts.path)
        self.device, self.secrets, self.max_bytes = device, secrets, max_bytes
        self.prefix = match[0] if match else ""
        self.ctx = tls.url_context(device, device["base_url"])
        patch_module(aoscx_session)  # its login creates its own requests session
        self.session = aoscx_session.Session(parts.netloc, match[1] if match else self.DEFAULT_API)
        with using(self.ctx):
            self.session.open(device["username"], secrets["password"])

    def get(self, method: str, url: httpx.URL, params: dict, timeout: float) -> dict:
        path, query = _split(url, self.device["base_url"], params)
        path = re.sub(r"^/?(rest/v\d+\.\d+/)?", "", path)  # pyaoscx adds /rest/vX.Y/ itself
        r = self.session.request("GET", path, params=query or None)
        if r.status_code == 401:
            with using(self.ctx):
                self.session.open(self.device["username"], self.secrets["password"])
            r = self.session.request("GET", path, params=query or None)
        return _response(r.status_code, r.headers, r.text, self.max_bytes) | {
            "_json": "json" in r.headers.get("content-type", "")}

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:  # noqa: BLE001
            pass

    def session_secrets(self) -> list[str]:
        return list(self.session.s.cookies.values())


def redfish_client(device: dict, secrets: dict, tls: Pinning, timeout: float, max_bytes: int, **kw):
    """HPE's library with a Redfish session where the BMC offers one (iLO, iDRAC, most BMCs). A BMC whose
    service root lists no SessionService (some small BMCs, emulators) gets plain HTTP Basic auth: the
    library needs that link even for its own Basic login."""
    try:
        return RedfishClient(device, secrets, tls, timeout, max_bytes)
    except Exception as exc:  # noqa: BLE001
        if "login url" not in str(exc).lower():
            raise
    return HttpxClient(device, secrets, tls, timeout, max_bytes, transport=kw.get("transport"))


ADAPTERS: dict[str, Callable] = {
    "generic": HttpxClient, "netbox": NetBoxClient, "unity": UnityClient, "vcenter": VCenterClient,
    "psm": PsmClient, "redfish": redfish_client, "proxmox": ProxmoxClient, "aoscx": AosCxClient,
}

PROBE_PATHS = {
    "netbox": "/api/status/", "vcenter": "/api/appliance/system/version", "proxmox": "/api2/json/version",
    "redfish": "/redfish/v1/Systems", "aoscx": "/system", "psm": "/configs/cluster/v1/cluster",
    "unity": "/api/types/system/instances", "generic": "/",
}


# --- gateway --------------------------------------------------------------------------------

class HttpGateway:
    def __init__(self, max_output_bytes: int, tls: Pinning | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.max_bytes = max_output_bytes
        self.tls = tls or Pinning(False)
        self.transport = transport  # injectable for tests (httpx-based clients only)
        self._clients: dict[str, tuple[str | None, object]] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _client(self, device: dict, secrets: dict, timeout: float):
        with self._guard:
            lock = self._locks.setdefault(device["id"], threading.Lock())
        with lock:
            cached = self._clients.get(device["id"])
            if cached and cached[0] != device.get("updated_at"):  # device edited: start a new session
                self.forget(device["id"])
                cached = None
            if cached is None:
                cls = ADAPTERS[DEVICE_TYPES[device["device_type"]].api_adapter]
                client = cls(device, secrets, tls=self.tls, timeout=timeout, max_bytes=self.max_bytes,
                             transport=self.transport)
                cached = (device.get("updated_at"), client)
                self._clients[device["id"]] = cached
            return cached[1]

    def forget(self, device_id: str) -> None:
        cached = self._clients.pop(device_id, None)
        if cached:
            cached[1].close()

    def close_all(self) -> None:
        for device_id in list(self._clients):
            self.forget(device_id)

    def request(self, device: dict, secrets: dict, method: str, path: str, params, timeout: float) -> dict:
        method = (method or "GET").upper()
        if method not in READ_METHODS:
            raise RequestRejected("Only read-only methods (GET, HEAD) are allowed")
        url = build_url(device["base_url"], path)
        params = validate_params(params)
        client = self._client(device, secrets, timeout)
        try:
            resp = client.get(method, url, params, timeout)
        except Exception:
            self.forget(device["id"])  # drop a possibly broken session; next call logs in again
            raise
        scrub = {**secrets, **{f"s{i}": v for i, v in enumerate(client.session_secrets())}}
        resp["body"] = scrub_output(resp["body"], scrub)
        if resp.pop("_json", False):
            try:
                resp["body"] = json.loads(resp["body"])
            except ValueError:
                pass
        return resp

    def test(self, device: dict, secrets: dict, timeout: float = 15) -> tuple[bool, str]:
        self.forget(device["id"])
        probe = PROBE_PATHS[DEVICE_TYPES[device["device_type"]].api_adapter]
        result = self.request(device, secrets, "GET", probe, None, timeout)
        return result["status_code"] < 400, f"GET {probe} -> HTTP {result['status_code']}"


def classify_http_error(exc: Exception) -> str:
    from .tls import is_mismatch

    if is_mismatch(exc):
        return "certificate_mismatch"
    if isinstance(exc, ApiAuthError):
        return "auth_failed"
    name = type(exc).__name__
    if isinstance(exc, httpx.TimeoutException) or "Timeout" in name:
        return "timeout"
    if "Auth" in name or "Login" in name or "401" in str(exc):
        return "auth_failed"
    if isinstance(exc, (httpx.HTTPError, OSError)) or "Connection" in name:
        return "connection_error"
    return "error"
