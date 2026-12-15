"""Device catalogue, validation, and helpers for keeping secrets out of responses and logs."""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import crypto
from .tls import parse_pins, validate_pins


@dataclass(frozen=True)
class DeviceType:
    label: str
    protocols: tuple[str, ...]  # access methods this type may enable; first is the default
    api_adapter: str = "generic"  # client used for the https protocol (see http_api.ADAPTERS)
    needs_platform: bool = False  # SSH via Netmiko requires a Netmiko platform
    default_platform: str | None = None


DEVICE_TYPES: dict[str, DeviceType] = {
    # network
    "aruba_cx": DeviceType("HPE Aruba AOS-CX switch", ("ssh", "https"), "aoscx", True, "aruba_aoscx"),
    "cisco_ios": DeviceType("Cisco IOS / IOS-XE", ("ssh",), needs_platform=True, default_platform="cisco_ios"),
    "switch": DeviceType("Network switch (other)", ("ssh", "https"), needs_platform=True),
    "router": DeviceType("Router (other)", ("ssh", "https"), needs_platform=True),
    "firewall": DeviceType("Firewall (other)", ("ssh", "https"), needs_platform=True),
    "pensando_psm": DeviceType("AMD Pensando PSM", ("https",), "psm"),
    # virtualisation
    "vcenter": DeviceType("VMware vCenter", ("https", "vsphere", "govc", "ssh"), "vcenter"),
    "esxi": DeviceType("VMware ESXi", ("vsphere", "govc", "ssh")),
    "proxmox": DeviceType("Proxmox VE", ("https", "ssh", "pvesh"), "proxmox"),
    "hyperv": DeviceType("Microsoft Hyper-V host", ("winrm", "ssh")),
    # servers and out-of-band management
    "windows": DeviceType("Windows Server", ("winrm", "ssh")),
    "linux": DeviceType("Linux server", ("ssh",)),
    "ilo": DeviceType("HPE iLO", ("https", "ssh"), "redfish"),
    "idrac": DeviceType("Dell iDRAC", ("https", "ssh"), "redfish"),
    "redfish_bmc": DeviceType("Other Redfish BMC", ("https", "ssh"), "redfish"),
    # storage, inventory, generic
    "unity": DeviceType("Dell EMC Unity", ("https", "ssh"), "unity"),
    "storage": DeviceType("Storage system (other)", ("https", "ssh")),
    "netbox": DeviceType("NetBox", ("https",), "netbox"),
    "generic_ssh": DeviceType("Generic SSH device", ("ssh",)),
    "generic_https": DeviceType("Generic HTTPS API", ("https",)),
}

PROTOCOL_LABELS = {"ssh": "SSH", "winrm": "WinRM (PowerShell)", "https": "HTTPS API", "vsphere": "vSphere SDK",
                   "govc": "govc (VMware CLI)", "pvesh": "pvesh (Proxmox API shell: API token, or SSH)"}
CONSOLE_PROTOCOLS = ("govc", "pvesh")  # command consoles; "allow changes" applies to these

COMMON_PLATFORMS = [
    "aruba_aoscx", "aruba_os", "aruba_procurve", "hp_procurve", "hp_comware", "cisco_ios",
    "cisco_xe", "cisco_nxos", "cisco_xr", "cisco_asa", "arista_eos", "juniper_junos",
    "dell_os10", "dell_force10", "huawei", "fortinet", "paloalto_panos", "checkpoint_gaia",
    "mikrotik_routeros", "linux",
]


@functools.cache
def netmiko_platforms() -> frozenset[str]:
    """Netmiko's driver names, loaded on first use: importing netmiko costs memory at start-up."""
    from netmiko.ssh_dispatcher import CLASS_MAPPER
    return frozenset(CLASS_MAPPER)


SECRET_FIELDS = ("password", "private_key", "key_passphrase", "api_token", "enable_password")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]+$")


class ValidationError(ValueError):
    pass


def validate_device(form: dict, *, existing: dict | None = None) -> dict:
    """Validate admin input and return a clean metadata dict (no secrets)."""
    data: dict = {}
    device_id = existing["id"] if existing else (form.get("id") or "").strip().lower()
    if not ID_RE.match(device_id):
        raise ValidationError("Device ID: lowercase letters, digits, '.', '_' or '-' (max 64)")
    data["id"] = device_id

    data["name"] = (form.get("name") or "").strip()[:128]
    if not data["name"]:
        raise ValidationError("Name is required")

    data["host"] = (form.get("host") or "").strip()
    if not HOST_RE.match(data["host"]):
        raise ValidationError("Host must be a hostname or IP address")

    dtype = form.get("device_type") or ""
    if dtype not in DEVICE_TYPES:
        raise ValidationError("Unknown device type")
    data["device_type"] = dtype
    spec = DEVICE_TYPES[dtype]

    raw = form.get("protocols")
    if isinstance(raw, str):
        raw = [p for p in raw.split(",") if p]
    protocols = [p for p in spec.protocols if p in (raw or [spec.protocols[0]])]
    unknown = set(raw or []) - set(spec.protocols)
    if unknown:
        raise ValidationError(f"{spec.label} does not support: {', '.join(sorted(unknown))}")
    if not protocols:
        raise ValidationError("Enable at least one access protocol")
    data["protocols"] = ",".join(protocols)

    try:
        port = int(form.get("port") or 22)
    except ValueError as exc:
        raise ValidationError("SSH port must be a number") from exc
    if not 1 <= port <= 65535:
        raise ValidationError("SSH port must be between 1 and 65535")
    data["port"] = port

    try:
        winrm_port = int(form.get("winrm_port") or 5985)
    except ValueError as exc:
        raise ValidationError("WinRM port must be a number") from exc
    if not 1 <= winrm_port <= 65535:
        raise ValidationError("WinRM port must be between 1 and 65535")
    data["winrm_port"] = winrm_port

    platform = (form.get("platform") or "").strip() or None
    if "ssh" in protocols:
        platform = platform or spec.default_platform
        if spec.needs_platform and not platform:
            raise ValidationError("Network devices need a Netmiko platform (e.g. aruba_aoscx)")
        if platform and platform not in netmiko_platforms():
            raise ValidationError(f"Unknown Netmiko platform {platform!r}")
    else:
        platform = None
    data["platform"] = platform

    data["username"] = (form.get("username") or "").strip() or None

    base_url = (form.get("base_url") or "").strip().rstrip("/") or None
    if {"https", "vsphere", "govc", "pvesh"} & set(protocols):
        if not base_url:
            base_url = f"https://{data['host']}"
        parts = urlsplit(base_url)
        if parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment or parts.username:
            raise ValidationError("Base URL must be a plain https:// URL")
    else:
        base_url = None
    data["base_url"] = base_url

    host_key = " ".join((form.get("host_key") or "").split()[:2]) or None
    if host_key:
        if not HOST_KEY_RE.match(host_key):
            raise ValidationError("Host key must look like 'ssh-ed25519 AAAA...'")
        try:
            base64.b64decode(host_key.split()[1], validate=True)
        except binascii.Error as exc:
            raise ValidationError("Host key is not valid base64") from exc
    data["host_key"] = host_key

    try:
        data["tls_pins"] = validate_pins(form.get("tls_pins"))
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc

    data["notes"] = (form.get("notes") or "").strip()[:2000] or None
    data["enabled"] = 1 if form.get("enabled") in ("on", "1", "true", True) else 0
    data["use_enable"] = 1 if form.get("use_enable") in ("on", "1", "true", True) else 0
    data["allow_changes"] = 1 if (set(CONSOLE_PROTOCOLS) & set(protocols)
                                  and form.get("allow_changes") in ("on", "1", "true", True)) else 0
    return data


def merge_secrets(old: dict, form: dict) -> dict:
    """Blank fields keep the stored value; a 'clear_<field>' checkbox removes it."""
    merged = dict(old)
    for f in SECRET_FIELDS:
        if form.get(f"clear_{f}"):
            merged.pop(f, None)
        value = form.get(f) or ""
        if f == "private_key":
            value = value.strip()
            if value:
                value += "\n"
        if value:
            merged[f] = value
    return merged


def protocols_of(device: dict) -> list[str]:
    return [p for p in (device.get("protocols") or "").split(",") if p]


def load_secrets(key, device: dict) -> dict:
    return crypto.decrypt_secrets(key, device["id"], device.get("secrets"))


def public_view(device: dict, *, detail: bool = False) -> dict:
    """The only device representation ever returned to agents."""
    view = {
        "id": device["id"],
        "name": device["name"],
        "host": device["host"],
        "device_type": device["device_type"],
        "protocols": protocols_of(device),
    }
    if detail:
        view.update(
            ssh_port=device["port"] if {"ssh", "pvesh"} & set(view["protocols"]) else None,
            winrm_port=device.get("winrm_port") if "winrm" in view["protocols"] else None,
            platform=device.get("platform"),
            base_url=device.get("base_url"),
            username=device.get("username"),
            notes=device.get("notes"),
            ssh_host_key_pinned=bool(device.get("host_key")),
            tls_certificates_pinned=sorted(parse_pins(device.get("tls_pins"))),
            changes_allowed=(bool(device.get("allow_changes"))
                             if set(CONSOLE_PROTOCOLS) & set(view["protocols"]) else None),
        )
    return view


def host_key_fingerprint(host_key: str) -> str:
    blob = base64.b64decode(host_key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|community|key)(\s*[=:]?\s*)(\S+)"
)


def redact(text: str | None, secrets: dict | None = None) -> str | None:
    """Mask known secret values and anything that looks like 'password X'."""
    if text is None:
        return None
    for value in (secrets or {}).values():
        if isinstance(value, str) and len(value) >= 4:
            text = text.replace(value, "********")
    return _SECRET_PATTERN.sub(lambda m: f"{m.group(1)}{m.group(2)}********", text)


class StreamMasker:
    """Masks stored credentials in a byte stream, including a value split across reads: a trailing
    fragment that could be the start of a credential is held back until the next chunk (or `flush()`
    at the end of the stream). Everything else, prompts included, passes through at once."""

    def __init__(self, secrets: dict):
        self.values = sorted({v.encode() for v in secrets.values() if isinstance(v, str) and len(v) >= 4},
                             key=len, reverse=True)
        self.buf = b""

    def _mask(self, data: bytes) -> bytes:
        for value in self.values:
            data = data.replace(value, b"********")
        return data

    def _held(self, data: bytes) -> int:
        longest = max((len(v) for v in self.values), default=1) - 1
        for k in range(min(len(data), longest), 0, -1):
            if any(v.startswith(data[-k:]) for v in self.values):
                return k
        return 0

    def feed(self, data: bytes) -> bytes:
        data = self._mask(self.buf + data)
        cut = len(data) - self._held(data)
        out, self.buf = data[:cut], data[cut:]
        return out

    def flush(self) -> bytes:
        out, self.buf = self._mask(self.buf), b""
        return out


def scrub_output(text: str, secrets: dict) -> str:
    """Remove stored credential values from device output (but leave other content intact)."""
    values = {v for v in secrets.values() if isinstance(v, str) and len(v) >= 4}
    for value in sorted(values, key=len, reverse=True):  # longest first: `abcd` inside `abcd1234`
        text = text.replace(value, "********")
    return text
