"""Optional structured parsing of Cisco CLI output with Cisco's pyATS/Genie parsers.

Installed with:  uv sync --extra cisco
Parsing works offline on the text the gateway already captured; Genie never connects to a device.
"""

from __future__ import annotations

import threading

# Netmiko platform -> Genie OS name
GENIE_OS = {
    "cisco_ios": "ios", "cisco_xe": "iosxe", "cisco_nxos": "nxos", "cisco_xr": "iosxr",
    "cisco_asa": "asa", "cisco_wlc": "aireos",
}

_lock = threading.Lock()  # Genie's parser loading is not thread-safe


class ParseUnavailable(Exception):
    pass


def supported(platform: str | None) -> bool:
    return platform in GENIE_OS


def parse(platform: str | None, command: str, output: str) -> dict:
    if not supported(platform):
        raise ParseUnavailable(f"Structured parsing is available only for Cisco platforms ({', '.join(GENIE_OS)})")
    try:
        from genie.conf.base import Device
    except ImportError as exc:
        raise ParseUnavailable("Cisco parsers are not installed on the gateway (uv sync --extra cisco)") from exc
    with _lock:
        device = Device("gateway-parse", os=GENIE_OS[platform])
        device.custom.setdefault("abstraction", {})["order"] = ["os"]
        try:
            return device.parse(command, output=output)
        except Exception as exc:  # noqa: BLE001 - ParserNotFound, SchemaEmptyParserError, ...
            name = type(exc).__name__
            msg = "No Genie parser for this command" if name == "ParserNotFound" else f"{name}: {exc}"
            raise ParseUnavailable(msg[:300]) from exc
