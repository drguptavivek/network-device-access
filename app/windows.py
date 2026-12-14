"""PowerShell execution on Windows Server / Hyper-V hosts over WinRM, using pypsrp
(PowerShell Remoting Protocol; the library Ansible uses).

Port 5985 uses HTTP with NTLM message encryption; port 5986 uses HTTPS.
Use DOMAIN\\user or user@domain for domain accounts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .devices import scrub_output
from .ssh import ExecResult
from .tls import Pinning, endpoint, is_mismatch

if TYPE_CHECKING:
    from pypsrp.client import Client


def _client(device: dict, secrets: dict, timeout: int, tls: Pinning) -> Client:
    from pypsrp.client import Client  # imported on first use: keeps start-up memory down

    port = device.get("winrm_port") or 5985
    client = Client(
        device["host"], port=port, ssl=port == 5986, auth="ntlm", encryption="auto",
        username=device.get("username") or "", password=secrets.get("password") or "",
        cert_validation=tls.verify_tls, connection_timeout=min(timeout, 30), operation_timeout=timeout,
        read_timeout=timeout + 10,
    )
    if port == 5986 and tls.pinning:  # HTTPS: pin the certificate before NTLM sends anything
        transport = client.wsman.transport
        transport.session = transport._build_session()
        tls.pin_session(transport.session, tls.context(device, endpoint(device["host"], port)))
    return client


def execute(device: dict, secrets: dict, script: str, timeout: int, max_bytes: int,
            tls: Pinning | None = None) -> ExecResult:
    try:
        output, streams, had_errors = _client(device, secrets, timeout, tls or Pinning(False)).execute_ps(script)
    except Exception as exc:  # noqa: BLE001
        name, text = type(exc).__name__, str(exc)
        kind = ("certificate_mismatch" if is_mismatch(exc)
                else "auth_failed" if "Authentication" in name or "401" in text or "credentials" in text.lower()
                else "timeout" if "Timeout" in name or "timed out" in text
                else "connection_error")
        return ExecResult(False, "", scrub_output(f"{name}: {text}", secrets), kind)
    raw = (output or "").encode()
    truncated = len(raw) > max_bytes
    output = scrub_output(raw[:max_bytes].decode(errors="ignore"), secrets)
    errors = "\n".join(str(e) for e in (streams.error or []))
    error = scrub_output(errors, secrets) or None
    # PowerShell remoting has no process exit code; success means no error records were written.
    return ExecResult(not had_errors, output, error, "powershell_error" if had_errors else None,
                      truncated=truncated)


def test(device: dict, secrets: dict, timeout: int = 15, tls: Pinning | None = None) -> ExecResult:
    result = execute(device, secrets, '"PowerShell $($PSVersionTable.PSVersion) on $env:COMPUTERNAME"',
                     timeout, 4096, tls)
    if result.success:
        result.output = "Connected; " + result.output.strip()
    return result
