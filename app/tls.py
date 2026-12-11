"""TLS certificate pinning for HTTPS devices (trust on first use, like SSH host keys).

Management interfaces (Proxmox, iLO, iDRAC, vCenter, ESXi, ...) mostly use self-signed certificates, so
the gateway cannot check them against a CA. Instead, the first time it connects to a device's HTTPS
endpoint it records the SHA-256 fingerprint of the certificate it was shown, and from then on every
connection to that endpoint must present the same certificate, or it is closed before anything (a
password, a token) is sent.

The check happens on the very connection the library then uses: `PinnedContext.wrap_socket` finishes the
TLS handshake and compares the certificate before returning the socket. httpx, urllib3/requests and
http.client (pyVmomi) all create their TLS connections through `SSLContext.wrap_socket`. govc checks the
fingerprint itself (`GOVC_TLS_KNOWN_HOSTS`).

Pins are stored per device as lines of `host:port FINGERPRINT` (the format govc's known-hosts file
uses). An administrator can view, edit or clear them in the device's settings. With GATEWAY_VERIFY_TLS
on, certificates are verified against the system's CAs instead and nothing is pinned.
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import threading
from typing import Callable
from urllib.parse import urlsplit

MARKER = "TLS certificate has changed"
FP_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")
ENDPOINT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):\d{1,5}$")


class CertificateChanged(ssl.SSLError):
    """The endpoint presented a certificate other than the pinned one."""


def fingerprint(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def normalize_fingerprint(value: str) -> str | None:
    hexdigits = re.sub(r"[\s:]", "", value.removeprefix("SHA256:").removeprefix("sha256:")).upper()
    if not re.fullmatch(r"[0-9A-F]{64}", hexdigits):
        return None
    return ":".join(hexdigits[i:i + 2] for i in range(0, 64, 2))


def endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def url_endpoint(url: str, default_port: int = 443) -> str:
    parts = urlsplit(url)
    return endpoint(parts.hostname or "", parts.port or default_port)


def parse_pins(text: str | None) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) == 2:
            pins[fields[0]] = fields[1]
    return pins


def format_pins(pins: dict[str, str]) -> str | None:
    return "\n".join(f"{ep} {fp}" for ep, fp in sorted(pins.items())) or None


def validate_pins(text: str | None) -> str | None:
    """The device form's pinned-certificates field: `host:port FINGERPRINT` per line."""
    pins: dict[str, str] = {}
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        fields = line.split(None, 1)
        fp = normalize_fingerprint(fields[1]) if len(fields) == 2 else None
        if not ENDPOINT_RE.match(fields[0]) or not fp:
            raise ValueError("Pinned TLS certificates: one `host:port SHA-256-fingerprint` per line")
        pins[fields[0]] = fp
    return format_pins(pins)


def changed_message(label: str, pinned: str, seen: str) -> str:
    return (f"{MARKER} for {label}: pinned {pinned}, presented {seen}. The gateway did not send anything. If "
            "the certificate was replaced on purpose, an administrator can clear the pinned certificate in "
            "the device's settings.")


def is_mismatch(exc: BaseException) -> bool:
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        e = stack.pop()
        if id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, CertificateChanged) or MARKER in str(e):
            return True
        stack += [x for x in (e.__cause__, e.__context__, *e.args) if isinstance(x, BaseException)]
        stack += [x for x in vars(e).values() if isinstance(x, BaseException)] if hasattr(e, "__dict__") else []
    return False


class PinnedContext(ssl.SSLContext):
    """An SSLContext for one endpoint that accepts only the pinned certificate (learning it on first use)."""

    def __new__(cls, *args, **kwargs):
        return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

    def __init__(self, label: str, expected: str | None, record: Callable[[str], str]):
        self.check_hostname = False
        self.verify_mode = ssl.CERT_NONE  # the pin replaces CA validation
        self.pin_label, self.pin_expected, self.pin_record = label, expected, record
        self.pin_lock = threading.Lock()

    def wrap_socket(self, sock, *args, **kwargs):
        ssock = super().wrap_socket(sock, *args, **kwargs)
        try:
            if not kwargs.get("do_handshake_on_connect", True):
                ssock.do_handshake()
            self.check_certificate(ssock.getpeercert(binary_form=True))
        except BaseException:
            ssock.close()
            raise
        return ssock

    def wrap_bio(self, *args, **kwargs):  # TLS over an HTTPS proxy: the certificate can't be checked here
        raise ssl.SSLError("TLS certificate pinning does not work through an HTTPS proxy")

    def check_certificate(self, der: bytes | None) -> None:
        if not der:
            raise CertificateChanged(f"{self.pin_label} presented no TLS certificate")
        seen = fingerprint(der)
        with self.pin_lock:
            if self.pin_expected is None:
                self.pin_expected = self.pin_record(seen)  # returns what is stored (another thread may have won)
            if seen != self.pin_expected:
                raise CertificateChanged(changed_message(self.pin_label, self.pin_expected, seen))


class Pinning:
    """Per-device TLS settings for the gateway's HTTPS clients."""

    def __init__(self, verify_tls: bool, store: Callable[[str, str, str], str] | None = None):
        # store(device_id, endpoint, fingerprint) -> the fingerprint now pinned for that endpoint
        self.verify_tls, self.store = verify_tls, store

    def context(self, device: dict, ep: str) -> ssl.SSLContext:
        if not self.pinning:
            return ssl.create_default_context() if self.verify_tls else _insecure_context()
        pinned = parse_pins(device.get("tls_pins")).get(ep)
        return PinnedContext(f"{device['id']} ({ep})", pinned,
                             lambda fp: self.store(device["id"], ep, fp))

    def url_context(self, device: dict, url: str, default_port: int = 443) -> ssl.SSLContext:
        return self.context(device, url_endpoint(url, default_port))

    def pin_now(self, device: dict, ep: str, timeout: float = 15) -> str | None:
        """Connect once to check (or learn) the endpoint's certificate; returns the pinned fingerprint.
        Used before handing the pin to a tool that checks it itself (govc)."""
        if not self.pinning:
            return None
        ctx = self.context(device, ep)
        host, port = ep.rsplit(":", 1)
        with socket.create_connection((host.strip("[]"), int(port)), timeout=timeout) as sock:
            ctx.wrap_socket(sock).close()
        return ctx.pin_expected

    @property
    def pinning(self) -> bool:
        return not self.verify_tls and self.store is not None

    def pin_session(self, session, ctx: ssl.SSLContext) -> None:
        """Make an existing requests session use ctx (when pinning)."""
        if isinstance(ctx, PinnedContext):
            session.mount("https://", requests_adapter(ctx))


# --- libraries that call `requests` themselves before a session can be set up ----------------------
# proxmoxer's password login (and ticket renewal) and pyaoscx's login call `requests.post` /
# `requests.Session()` from inside the library. Those modules get a stand-in `requests` that, while the
# calling thread is `using(ctx)`, makes those calls through a session pinned to `ctx`.

_current = threading.local()


class using:
    """`with using(ctx):` library calls in this thread that are routed through `patch_module` use ctx."""

    def __init__(self, ctx: ssl.SSLContext | None):
        self.ctx = ctx

    def __enter__(self):
        self.previous = getattr(_current, "ctx", None)
        _current.ctx = self.ctx
        return self

    def __exit__(self, *exc):
        _current.ctx = self.previous


def pinned_session(ctx: ssl.SSLContext | None = None):
    import requests

    session = requests.Session()
    ctx = ctx or getattr(_current, "ctx", None)
    if isinstance(ctx, PinnedContext):
        session.mount("https://", requests_adapter(ctx))
        session.verify = False
    return session


class _RequestsStandIn:
    def __init__(self, real):
        self._real = real

    def __getattr__(self, name):
        return getattr(self._real, name)

    def Session(self):  # mirrors requests.Session
        return pinned_session()

    def request(self, method, url, **kwargs):
        with pinned_session() as session:
            return session.request(method, url, **kwargs)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)


def patch_module(module) -> None:
    """Give `module` the stand-in `requests` (idempotent)."""
    if not isinstance(module.requests, _RequestsStandIn):
        module.requests = _RequestsStandIn(module.requests)


def requests_adapter(ctx: ssl.SSLContext):
    """A requests HTTPAdapter whose connections use `ctx` (mount it on a session's https://)."""
    from requests.adapters import HTTPAdapter

    class PinnedAdapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            kwargs["ssl_context"] = ctx
            return super().init_poolmanager(*args, **kwargs)

    return PinnedAdapter()


def _insecure_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
