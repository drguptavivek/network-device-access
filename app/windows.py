"""PowerShell execution on Windows Server / Hyper-V hosts over WinRM (pywinrm).

Port 5985 uses HTTP with NTLM message encryption; port 5986 uses HTTPS.
Use DOMAIN\\user or user@domain for domain accounts.
"""

from __future__ import annotations

import winrm

from .devices import scrub_output
from .ssh import ExecResult


def _session(device: dict, secrets: dict, timeout: int) -> winrm.Session:
    port = device.get("winrm_port") or 5985
    scheme = "https" if port == 5986 else "http"
    return winrm.Session(
        f"{scheme}://{device['host']}:{port}/wsman",
        auth=(device.get("username") or "", secrets.get("password") or ""),
        transport="ntlm", server_cert_validation="ignore",
        read_timeout_sec=timeout + 10, operation_timeout_sec=timeout,
    )


def execute(device: dict, secrets: dict, script: str, timeout: int, max_bytes: int) -> ExecResult:
    try:
        r = _session(device, secrets, timeout).run_ps(script)
    except Exception as exc:  # noqa: BLE001
        name = type(exc).__name__
        kind = ("auth_failed" if "Unauthorized" in name or "401" in str(exc)
                else "timeout" if "Timeout" in name else "connection_error")
        return ExecResult(False, "", scrub_output(f"{name}: {exc}", secrets), kind)
    out = r.std_out or b""
    truncated = len(out) > max_bytes
    output = scrub_output(out[:max_bytes].decode("utf-8", errors="replace"), secrets)
    error = scrub_output((r.std_err or b"").decode("utf-8", errors="replace"), secrets) or None
    ok = r.status_code == 0
    return ExecResult(ok, output, error, None if ok else "nonzero_exit", exit_code=r.status_code, truncated=truncated)


def test(device: dict, secrets: dict, timeout: int = 15) -> ExecResult:
    result = execute(device, secrets, "$PSVersionTable.PSVersion.ToString(); hostname", timeout, 4096)
    if result.success:
        result.output = "Connected; PowerShell " + " on ".join(result.output.split())
    return result
