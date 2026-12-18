"""FastAPI application factory: agent REST API + minimal admin UI (plain HTTP on localhost)."""

from __future__ import annotations

import asyncio
from html import escape
import hmac
import json
import re
import shlex
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from fastapi.templating import Jinja2Templates
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import crypto, parsing, windows
from .config import Settings
from .db import Database
from .devices import (COMMON_PLATFORMS, DEVICE_TYPES, PROTOCOL_LABELS, SECRET_FIELDS, ValidationError,
                      host_key_fingerprint, load_secrets, merge_secrets, protocols_of, public_view, redact,
                      StreamMasker, scrub_output as redact_output, validate_device)
from .govc import GovcSessions
from .pvesh import PveshSessions
from .tls import Pinning, is_mismatch, parse_pins
from .http_api import HttpGateway, RequestRejected, classify_http_error
from .ssh import HumanInControl, SessionPool, SSHExecutor, compile_expect, tidy
from .vault import AgentToken, BadPassphrase, NotInitialized, RateLimited, Vault
from .vsphere import QueryRejected, VSphereGateway

HERE = Path(__file__).parent
ADMIN_COOKIE = "cg_admin"


# --- request models ----------------------------------------------------------------------

class ExecuteRequest(BaseModel):
    command: str = Field(min_length=1, max_length=4096)
    timeout: int = Field(default=30, ge=1)
    protocol: Literal["ssh", "winrm", "govc", "pvesh"] | None = None  # default: first enabled shell-like protocol
    parse: bool = False  # Cisco only: also return Genie-parsed structured output
    shell: bool = False  # servers: run in a persistent interactive shell instead of a one-shot exec channel
    expect: str | None = Field(default=None, max_length=200)  # regex for a custom prompt to stop at
    reset: bool = False  # close this token's session to the device first and start a fresh one

    @field_validator("expect")
    @classmethod
    def valid_regex(cls, v: str | None) -> str | None:
        if v is not None:
            compile_expect(v)  # ValueError (422) outside the safe subset
        return v

    @field_validator("command")
    @classmethod
    def single_line(cls, v: str) -> str:
        if any(c in v for c in "\r\n\x00"):
            raise ValueError("command must be a single line")
        return v.strip()


class ApiRequest(BaseModel):
    method: str = "GET"
    path: str = Field(min_length=1, max_length=4096)
    params: dict | None = None
    timeout: int = Field(default=30, ge=1)


class VSphereQuery(BaseModel):
    type: str
    properties: list[str]
    moref: str | None = None
    limit: int = Field(default=500, ge=1, le=5000)
    timeout: int = Field(default=60, ge=1)


class AdminRedirect(Exception):
    pass


async def acquire_lock(lock: threading.Lock, timeout: float) -> bool:
    """Wait for a session lock in a thread. If the waiting task is cancelled (the browser tab closed),
    a lock the thread still obtains is released, instead of being held forever."""
    fut = asyncio.ensure_future(asyncio.to_thread(lock.acquire, True, timeout))
    try:
        return await asyncio.shield(fut)
    except asyncio.CancelledError:
        fut.add_done_callback(lambda f: lock.release() if not f.cancelled() and f.result() else None)
        raise


def create_app(settings: Settings | None = None, http_transport: httpx.BaseTransport | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    db = Database(settings.db_path)
    vault = Vault(settings, db)
    def masked(session, device: dict | None, text: str) -> str:
        """Mask stored credentials and anything the administrator typed as hidden input."""
        secrets = load_secrets(vault.key(), device) if device and vault.unlocked else {}
        secrets.update({f"human{i}": v for i, v in enumerate(session.human_secrets)})
        return redact_output(text, secrets)

    def save_transcript(key: tuple, session) -> None:
        """Called whenever an SSH session closes (idle, reset, revoke, lock, error)."""
        owner, device_id, mode = key
        text = masked(session, db.get_device(device_id), session.transcript.raw_text())  # raw; tidied on display
        tid = db.save_transcript(owner, device_id, mode, session.opened_at, text)
        db.audit(actor=f"token:{owner}", action="ssh.session.closed", device_id=device_id, success=True,
                 detail=str(tid))

    pool = SessionPool(idle_seconds=settings.ssh_session_idle_seconds, max_sessions=settings.max_sessions,
                       transcript_bytes=settings.transcript_bytes, on_close=save_transcript)

    def pin_host_key(device_id: str, key_line: str) -> None:
        db.set_host_key(device_id, key_line)
        db.audit(actor="gateway", action="ssh.hostkey.pinned", device_id=device_id, success=True,
                 detail=host_key_fingerprint(key_line))

    ssh = SSHExecutor(settings.data_dir, settings.max_output_bytes, pool, pin_host_key)

    def pin_tls(device_id: str, endpoint: str, fingerprint: str) -> str:
        pinned, new = db.set_tls_pin(device_id, endpoint, fingerprint)
        if new:
            db.audit(actor="gateway", action="tls.certificate.pinned", device_id=device_id, success=True,
                     detail=f"{endpoint} SHA256 {fingerprint}")
        return pinned

    tls = Pinning(settings.verify_tls, store=pin_tls)
    def console_audit(actor, device_id, tool, args, result, refusal, secrets) -> None:
        error = ("refused" if refusal else None if result is None else result.error if result.error
                 else "timeout" if result.timed_out
                 else "interrupted" if result.interrupted else "nonzero_exit" if result.exit_code else None)
        db.audit(actor=actor, action=f"{tool}.execute", device_id=device_id, success=error is None,
                 detail=redact(shlex.join(args), secrets)[:500], error=error)

    limits = dict(max_bytes=settings.max_output_bytes, max_timeout=settings.max_timeout, audit=console_audit)
    consoles = {  # command consoles (see console.py), by protocol
        "govc": GovcSessions(pool, binary=settings.govc_path, tls=tls, **limits),
        "pvesh": PveshSessions(pool, connect=lambda d, s: ssh._paramiko_connect(d, s, 30),
                               tls=tls, **limits),
    }
    http = HttpGateway(settings.max_output_bytes, tls=tls, transport=http_transport)
    vsphere = VSphereGateway(settings.max_output_bytes, tls=tls)
    for cb in (pool.close_all, http.close_all, vsphere.close_all):
        vault.on_lock(cb)

    @asynccontextmanager
    async def lifespan(_app):
        pool.start(valid_owners=lambda: {t.id for t in vault.list_tokens()} | {"admin"})
        yield
        pool.stop()
        vault.lock()  # log out of device sessions on shutdown

    app = FastAPI(title="Credential Gateway", version="0.1.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
    app.state.settings, app.state.db, app.state.vault = settings, db, vault
    app.state.ssh, app.state.http, app.state.vsphere = ssh, http, vsphere
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(DEVICE_TYPES=DEVICE_TYPES, PROTOCOL_LABELS=PROTOCOL_LABELS,
                                 protocols_of=protocols_of)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    # --- middleware ------------------------------------------------------------------------
    @app.middleware("http")
    async def security(request: Request, call_next):
        # Cross-origin form posts (e.g. a malicious page trying to run first-time setup, which has no CSRF
        # token). Browsers send Origin on every POST; "null" (a sandboxed iframe, a data: page) is not ours.
        # Sec-Fetch-Site "same-site" covers other ports on 127.0.0.1 too: only our own pages may post.
        # Clients that are not browsers (agents, cgw) send neither header.
        if request.method == "POST":
            origin = request.headers.get("origin")
            site = request.headers.get("sec-fetch-site")
            if (site in ("cross-site", "same-site")
                    or (origin is not None and (origin == "null"
                                                or urlsplit(origin).netloc != request.headers.get("host")))):
                return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        # same-origin, not no-referrer: under no-referrer browsers send `Origin: null` on our own form posts,
        # which would be indistinguishable from a sandboxed attacker page. Other sites still get no Referer.
        response.headers["Referrer-Policy"] = "same-origin"
        if not request.url.path.startswith("/static"):
            response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith("/api"):
            # xterm.js creates <style> elements at runtime, so the terminal page allows inline styles;
            # scripts stay restricted to the gateway's own files everywhere.
            styles = " style-src 'self' 'unsafe-inline';" if request.url.path.endswith("/terminal") else ""
            response.headers["Content-Security-Policy"] = (
                f"default-src 'self';{styles} frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
            response.headers["X-Frame-Options"] = "DENY"
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    # --- agent authentication ----------------------------------------------------------------
    def agent(request: Request) -> AgentToken:
        if not vault.unlocked:
            raise HTTPException(503, "Gateway is locked")
        header = request.headers.get("authorization", "")
        scheme, _, raw = header.partition(" ")
        token = vault.authenticate(raw.strip()) if scheme.lower() == "bearer" else None
        if token is None:
            raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
        return token

    def device_for(token: AgentToken, device_id: str, protocol: str | None = None) -> dict:
        device = db.get_device(device_id)
        if not device or not device["enabled"] or not token.allows(device_id):
            raise HTTPException(404, "Device not found or not permitted for this token")
        if protocol and protocol not in protocols_of(device):
            raise HTTPException(400, f"Device {device_id} does not have {PROTOCOL_LABELS[protocol]} enabled")
        return device

    def terminal_protocol(device: dict, requested: str | None) -> str:
        """Which interactive session a terminal uses: SSH, or a command console (govc, pvesh)."""
        enabled = protocols_of(device)
        if requested:
            if requested not in ("ssh", *consoles) or requested not in enabled:
                raise HTTPException(400, f"Device {device['id']} has no {requested} terminal")
            return requested
        for p in ("ssh", *consoles):
            if p in enabled:
                return p
        raise HTTPException(400, f"Device {device['id']} has no terminal access (SSH, govc or pvesh) enabled")

    def interactive_session(device: dict, secrets: dict, owner: str, actor: str, protocol: str):
        if protocol in consoles:
            return consoles[protocol].session(device, secrets, owner, actor)
        return ssh.terminal_session(device, secrets, owner=owner)

    def terminal_url(request: Request, sid: str) -> str:
        return f"{str(request.base_url).rstrip('/')}/admin/sessions/{sid}/terminal"

    def secrets_for(device: dict) -> dict:
        return load_secrets(vault.key(), device)

    # --- agent API ---------------------------------------------------------------------------
    @app.get("/api/status")
    def status(request: Request):
        header = request.headers.get("authorization", "")
        raw = header[7:].strip() if header.lower().startswith("bearer ") else None
        token = vault.authenticate(raw) if raw else None
        return {
            "initialized": vault.initialized,
            "locked": not vault.unlocked,
            "token_valid": bool(token) if raw else None,
            "token_expires_at": token.expires_at.isoformat() if token else None,
        }

    @app.get("/api/devices")
    def list_devices(token: AgentToken = Depends(agent)):
        return [public_view(d) for d in db.list_devices() if d["enabled"] and token.allows(d["id"])]

    @app.get("/api/devices/{device_id}")
    def get_device(device_id: str, token: AgentToken = Depends(agent)):
        return public_view(device_for(token, device_id), detail=True)

    @app.post("/api/devices/{device_id}/execute")
    def execute(device_id: str, body: ExecuteRequest, token: AgentToken = Depends(agent)):
        device = device_for(token, device_id)
        enabled = protocols_of(device)
        protocol = body.protocol or next((p for p in enabled if p in ("ssh", "winrm", *consoles)), "ssh")
        device_for(token, device_id, protocol)  # 400 if that protocol is not enabled
        secrets = secrets_for(device)
        timeout = min(body.timeout, settings.max_timeout)
        start = time.monotonic()
        if protocol in consoles:
            result = consoles[protocol].execute(device, secrets, body.command, timeout, owner=token.id,
                                                actor=token.actor)
        elif protocol == "ssh":
            result = ssh.execute(device, secrets, body.command, timeout, owner=token.id,
                                 shell=body.shell, expect=body.expect, reset=body.reset)
        else:
            result = windows.execute(device, secrets, body.command, timeout, settings.max_output_bytes, tls)
        parsed = parse_error = None
        if body.parse:
            if protocol != "ssh" or not result.success:
                parse_error = "Nothing to parse" if not result.success else "Parsing applies to SSH CLI output"
            else:
                try:
                    parsed = parsing.parse(device.get("platform"), body.command, result.output)
                except parsing.ParseUnavailable as exc:
                    parse_error = str(exc)
        ms = int((time.monotonic() - start) * 1000)
        if protocol not in consoles:  # consoles audit each command themselves
            db.audit(actor=token.actor, action=f"{protocol}.execute", device_id=device_id,
                     detail=redact(body.command, secrets), success=result.success, duration_ms=ms,
                     error=result.error_type)
        return {"device_id": device_id, "protocol": protocol, "mode": result.mode,
                "session_reused": result.session_reused, "success": result.success, "output": result.output,
                "error": result.error, "error_type": result.error_type, "exit_code": result.exit_code,
                "truncated": result.truncated, "duration_ms": ms,
                **({"parsed": parsed, "parse_error": parse_error} if body.parse else {})}

    @app.get("/api/devices/{device_id}/session")
    def ssh_session(device_id: str, request: Request, token: AgentToken = Depends(agent)):
        """The agent's SSH session(s) to this device as the terminal shows them: live ones first,
        then the most recent closed ones."""
        device = device_for(token, device_id)
        terminal_protocol(device, None)  # 400 unless the device has SSH or govc
        sessions = [
            {"mode": key[2], "open": True, "opened_at": s.opened_at, "closed_at": None,
             "waiting_at_prompt": s.at_custom_prompt, "human_in_control": s.human_control,
             "terminal_url": terminal_url(request, s.sid) if key[2] != "exec" else None,
             "transcript": masked(s, device, s.transcript.text())}
            for key, s in pool.sessions_for(token.id, device_id)
        ]
        sessions += [
            {"mode": t["mode"], "open": False, "opened_at": t["opened_at"], "closed_at": t["closed_at"],
             "transcript": tidy(t["transcript"])}
            for t in db.list_transcripts(token.id, device_id)
        ]
        return {"device_id": device_id, "sessions": sessions}

    @app.post("/api/devices/{device_id}/handoff")
    def handoff(device_id: str, request: Request, protocol: str | None = None,
                token: AgentToken = Depends(agent)):
        """Open (or reuse) this agent's interactive session to the device and return a link for the
        user: it opens the session in the browser terminal, read-only until they click Take over.
        `protocol`: ssh (default when enabled), govc or pvesh."""
        device = device_for(token, device_id)
        protocol = terminal_protocol(device, protocol)
        secrets = secrets_for(device)
        mode = protocol if protocol in consoles else None
        try:
            s = interactive_session(device, secrets, token.id, token.actor, protocol)
        except HumanInControl:
            s = next(s for _, s in pool.sessions_for(token.id, device_id)
                     if (s.mode == mode if mode else s.mode in ("cli", "shell")))
        except Exception as exc:  # noqa: BLE001
            db.audit(actor=token.actor, action="ssh.terminal.handoff", device_id=device_id, success=False,
                     error="connection_error")
            return {"device_id": device_id, "success": False, "terminal_url": None,
                    "error": redact_output(f"{type(exc).__name__}: {exc}", secrets), "error_type": "connection_error"}
        db.audit(actor=token.actor, action="ssh.terminal.handoff", device_id=device_id, success=True, detail=s.mode)
        return {"device_id": device_id, "success": True, "mode": s.mode, "terminal_url": terminal_url(request, s.sid),
                "human_in_control": s.human_control, "error": None, "error_type": None}

    @app.post("/api/devices/{device_id}/request")
    def api_request(device_id: str, body: ApiRequest, token: AgentToken = Depends(agent)):
        device = device_for(token, device_id, "https")
        secrets = secrets_for(device)
        timeout = min(body.timeout, settings.max_timeout)
        start = time.monotonic()
        detail = redact(f"{body.method.upper()} {body.path}", secrets)
        try:
            resp = http.request(device, secrets, body.method, body.path, body.params, timeout)
            error = error_type = None
            success = resp["status_code"] < 400
        except RequestRejected as exc:
            db.audit(actor=token.actor, action="api.request", device_id=device_id, detail=detail,
                     success=False, error="rejected")
            raise HTTPException(422, str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            resp = {"status_code": None, "headers": {}, "body": None, "truncated": False}
            error, error_type, success = redact(f"{type(exc).__name__}: {exc}", secrets), classify_http_error(exc), False
        ms = int((time.monotonic() - start) * 1000)
        db.audit(actor=token.actor, action="api.request", device_id=device_id, detail=detail,
                 success=success, duration_ms=ms, error=error_type or (None if success else f"http_{resp['status_code']}"))
        return {"device_id": device_id, "success": success, **resp, "error": error,
                "error_type": error_type, "duration_ms": ms}

    @app.post("/api/devices/{device_id}/vsphere/query")
    def vsphere_query(device_id: str, body: VSphereQuery, token: AgentToken = Depends(agent)):
        device = device_for(token, device_id, "vsphere")
        secrets = secrets_for(device)
        start = time.monotonic()
        detail = f"{body.type} [{','.join(body.properties)[:500]}]" + (f" moref={body.moref}" if body.moref else "")
        try:
            result = vsphere.query(device, secrets, body.type, body.properties, body.moref, body.limit,
                                   min(body.timeout, settings.max_timeout))
            error = error_type = None
            success = True
        except QueryRejected as exc:
            db.audit(actor=token.actor, action="vsphere.query", device_id=device_id, detail=detail,
                     success=False, error="rejected")
            raise HTTPException(422, str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            vsphere.forget(device_id)
            result = {"count": 0, "objects": [], "truncated": False}
            msg = getattr(exc, "msg", None) or str(exc)
            error, success = redact(f"{type(exc).__name__}: {msg}", secrets), False
            error_type = ("certificate_mismatch" if is_mismatch(exc)
                          else "auth_failed" if "InvalidLogin" in type(exc).__name__ else "error")
        ms = int((time.monotonic() - start) * 1000)
        db.audit(actor=token.actor, action="vsphere.query", device_id=device_id, detail=detail,
                 success=success, duration_ms=ms, error=error_type)
        return {"device_id": device_id, "success": success, **result, "error": error,
                "error_type": error_type, "duration_ms": ms}

    # --- admin authentication ---------------------------------------------------------------
    @app.exception_handler(AdminRedirect)
    async def _to_unlock(request: Request, _exc: AdminRedirect):
        target = "/unlock" if vault.initialized else "/setup"
        if vault.initialized and request.method == "GET" and not request.headers.get("hx-request"):
            target += "?" + urlencode({"next": request.url.path})  # e.g. a terminal link from an agent
        if request.headers.get("hx-request"):
            return Response(status_code=204, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    async def admin(request: Request):
        session = vault.admin_session(request.cookies.get(ADMIN_COOKIE))
        if session is None:
            raise AdminRedirect()
        if request.method == "POST":
            sent = request.headers.get("x-csrf-token") or (await request.form()).get("csrf", "")
            if not hmac.compare_digest(str(sent), session.csrf):
                raise HTTPException(403, "CSRF check failed")
        request.state.csrf = session.csrf
        return session

    def page(request: Request, name: str, status_code: int = 200, **ctx):
        ctx.setdefault("csrf", getattr(request.state, "csrf", None))
        ctx.setdefault("unlocked", vault.unlocked)
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    def safe_next(value) -> str:
        value = str(value or "")
        return value if re.fullmatch(r"/admin/[A-Za-z0-9/_-]*", value) else "/admin/devices"

    def login_response(sid: str, next_path: str = "/admin/devices") -> RedirectResponse:
        resp = RedirectResponse(safe_next(next_path), status_code=303)
        resp.set_cookie(ADMIN_COOKIE, sid, httponly=True, samesite="strict", path="/")
        return resp

    # --- setup / unlock / lock ---------------------------------------------------------------
    @app.get("/")
    def root():
        return RedirectResponse("/admin/devices" if vault.unlocked else "/unlock", status_code=303)

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request):
        if vault.initialized:
            return RedirectResponse("/unlock", status_code=303)
        return page(request, "setup.html", min_len=settings.min_passphrase_length)

    @app.post("/setup")
    async def setup(request: Request):
        form = await request.form()
        passphrase, confirm = str(form.get("passphrase", "")), str(form.get("confirm", ""))
        try:
            if passphrase != confirm:
                raise BadPassphrase("Passphrases do not match")
            sid = vault.initialize(passphrase)
        except BadPassphrase as exc:
            return page(request, "setup.html", 400, error=str(exc), min_len=settings.min_passphrase_length)
        db.audit(actor="admin", action="setup", success=True)
        return login_response(sid)

    @app.get("/unlock", response_class=HTMLResponse)
    def unlock_form(request: Request):
        if not vault.initialized:
            return RedirectResponse("/setup", status_code=303)
        return page(request, "unlock.html", next=safe_next(request.query_params.get("next")))

    @app.post("/unlock")
    async def unlock(request: Request):
        form = await request.form()
        was_unlocked = vault.unlocked
        try:
            sid = vault.unlock(str(form.get("passphrase", "")))
        except NotInitialized:
            return RedirectResponse("/setup", status_code=303)
        except RateLimited as exc:
            return page(request, "unlock.html", 429, error=str(exc), next=safe_next(form.get("next")))
        except BadPassphrase as exc:
            db.audit(actor="admin", action="unlock", success=False, error="bad_passphrase")
            return page(request, "unlock.html", 401, error=str(exc), next=safe_next(form.get("next")))
        db.audit(actor="admin", action="admin.login" if was_unlocked else "unlock", success=True)
        return login_response(sid, form.get("next"))

    @app.post("/lock")
    def lock(_s=Depends(admin)):
        vault.lock()
        db.audit(actor="admin", action="lock", success=True)
        resp = RedirectResponse("/unlock", status_code=303)
        resp.headers["HX-Redirect"] = "/unlock"
        resp.delete_cookie(ADMIN_COOKIE, path="/")
        return resp

    # --- devices -----------------------------------------------------------------------------
    def form_dict(form) -> dict:
        data = {k: form.get(k) for k in form.keys()}
        data["protocols"] = form.getlist("protocols")
        return data

    @app.get("/admin/devices", response_class=HTMLResponse)
    def devices_page(request: Request, _s=Depends(admin)):
        return page(request, "devices.html", devices=db.list_devices(), fingerprint=_fp)

    @app.get("/admin/devices/new", response_class=HTMLResponse)
    def new_device(request: Request, _s=Depends(admin)):
        return page(request, "device_form.html", device={"enabled": 1, "port": 22, "protocols": ""},
                    stored=set(), platforms=COMMON_PLATFORMS, is_new=True)

    @app.post("/admin/devices")
    async def create_device(request: Request, _s=Depends(admin)):
        form = await request.form()
        raw = form_dict(form)
        try:
            data = validate_device(raw)
            if db.get_device(data["id"]):
                raise ValidationError(f"Device ID {data['id']!r} already exists")
        except ValidationError as exc:
            return page(request, "device_form.html", 400, device=raw, stored=set(), error=str(exc),
                        platforms=COMMON_PLATFORMS, is_new=True)
        secrets = merge_secrets({}, raw)
        db.insert_device(data, crypto.encrypt_secrets(vault.key(), data["id"], secrets))
        db.audit(actor="admin", action="device.create", device_id=data["id"], success=True)
        return RedirectResponse("/admin/devices", status_code=303)

    @app.get("/admin/devices/{device_id}/edit", response_class=HTMLResponse)
    def edit_device(request: Request, device_id: str, _s=Depends(admin)):
        device = db.get_device(device_id) or _not_found()
        stored = {k for k in load_secrets(vault.key(), device)}
        return page(request, "device_form.html", device=device, stored=stored, platforms=COMMON_PLATFORMS,
                    is_new=False)

    @app.post("/admin/devices/{device_id}")
    async def update_device(request: Request, device_id: str, _s=Depends(admin)):
        existing = db.get_device(device_id) or _not_found()
        form = await request.form()
        raw = form_dict(form)
        old = load_secrets(vault.key(), existing)
        try:
            data = validate_device(raw, existing=existing)
        except ValidationError as exc:
            return page(request, "device_form.html", 400, device={**existing, **raw, "id": device_id},
                        stored=set(old), error=str(exc), platforms=COMMON_PLATFORMS, is_new=False)
        secrets = merge_secrets(old, raw)
        pool.drop_where(lambda k: k[1] == device_id)  # sessions use the old host/credentials/permissions
        http.forget(device_id)
        vsphere.forget(device_id)
        db.update_device(device_id, data, crypto.encrypt_secrets(vault.key(), device_id, secrets))
        changed = sorted(f for f in SECRET_FIELDS if old.get(f) != secrets.get(f))
        db.audit(actor="admin", action="device.update", device_id=device_id, success=True,
                 detail=f"credentials changed: {', '.join(changed)}" if changed else None)
        return RedirectResponse("/admin/devices", status_code=303)

    @app.post("/admin/devices/{device_id}/delete")
    def delete_device(device_id: str, _s=Depends(admin)):
        pool.drop_where(lambda k: k[1] == device_id)  # before the row goes: transcripts are masked with it
        http.forget(device_id)
        vsphere.forget(device_id)
        db.delete_device(device_id)
        db.audit(actor="admin", action="device.delete", device_id=device_id, success=True)
        return RedirectResponse("/admin/devices", status_code=303)

    @app.post("/admin/devices/{device_id}/test", response_class=HTMLResponse)
    def test_device(request: Request, device_id: str, _s=Depends(admin)):
        device = db.get_device(device_id) or _not_found()
        secrets = load_secrets(vault.key(), device)
        results = []
        for proto in protocols_of(device):
            try:
                if proto in ("ssh", "winrm"):
                    r = (ssh.test(device, secrets) if proto == "ssh"
                         else windows.test(device, secrets, tls=tls))
                    ok, msg = r.success, r.output or r.error
                elif proto == "https":
                    ok, msg = http.test(device, secrets)
                elif proto in consoles:
                    ok, msg = consoles[proto].test(device, secrets)
                else:
                    ok, msg = vsphere.test(device, secrets)
            except Exception as exc:  # noqa: BLE001
                ok, msg = False, redact(f"{type(exc).__name__}: {getattr(exc, 'msg', None) or exc}", secrets)
            results.append((PROTOCOL_LABELS[proto], ok, msg))
        pins = parse_pins((db.get_device(device_id) or {}).get("tls_pins"))
        for endpoint, fingerprint in sorted(pins.items()):  # so a new pin can be compared with the device's own
            results.append((f"TLS certificate {endpoint}", True, f"pinned, SHA-256 {fingerprint}"))
        db.audit(actor="admin", action="device.test", device_id=device_id, success=all(r[1] for r in results))
        return page(request, "partials/test_result.html", results=results)

    # --- tokens -------------------------------------------------------------------------------
    @app.get("/admin/tokens", response_class=HTMLResponse)
    def tokens_page(request: Request, _s=Depends(admin)):
        return page(request, "tokens.html", tokens=vault.list_tokens(), devices=db.list_devices(),
                    default_ttl=settings.default_token_ttl_minutes, max_ttl=settings.max_token_ttl_minutes)

    @app.post("/admin/tokens", response_class=HTMLResponse)
    async def create_token(request: Request, _s=Depends(admin)):
        form = await request.form()
        try:
            ttl = int(form.get("ttl_minutes") or settings.default_token_ttl_minutes)
        except ValueError:
            ttl = settings.default_token_ttl_minutes
        device_ids = [str(d) for d in form.getlist("device_ids")]
        unknown = [d for d in device_ids if not db.get_device(d)]
        if unknown:  # never widen a restricted token to "all devices" because its devices are gone
            return HTMLResponse(f"Unknown device(s): {escape(', '.join(unknown))}. Reload the page and try again.",
                                status_code=400)
        raw, token = vault.create_token(str(form.get("name", "")), ttl, device_ids or None)
        db.audit(actor="admin", action="token.create", success=True,
                 detail=f"{token.id}:{token.name} devices={','.join(device_ids) or 'all'} expires={token.expires_at:%Y-%m-%d %H:%M}Z")
        base = str(request.base_url).rstrip("/")
        return page(request, "token_created.html", token=token, raw=raw, base_url=base)

    @app.post("/admin/tokens/{token_id}/revoke")
    def revoke_token(token_id: str, _s=Depends(admin)):
        ok = vault.revoke_token(token_id)
        pool.drop_where(lambda key: key[0] == token_id)  # close that agent's SSH sessions now
        db.audit(actor="admin", action="token.revoke", detail=token_id, success=ok)
        return RedirectResponse("/admin/tokens", status_code=303)

    # --- live sessions (administrator joins an agent's session) ----------------------------------
    def live_session(sid: str):
        found = pool.find(sid)
        if not found:
            raise HTTPException(404, "Session is no longer open")
        return found

    @app.get("/admin/sessions", response_class=HTMLResponse)
    def sessions_page(request: Request, _s=Depends(admin)):
        names = {t.id: t.name for t in vault.list_tokens()}
        now = time.monotonic()
        rows = [{"sid": s.sid, "owner": k[0], "agent": names.get(k[0], "?"), "device_id": k[1], "mode": k[2],
                 "opened_at": s.opened_at, "idle": int(now - s.last_used), "waiting": s.at_custom_prompt,
                 "busy": s.lock.locked()} for k, s in pool.all()]
        return page(request, "sessions.html", rows=sorted(rows, key=lambda r: r["idle"]))

    @app.get("/admin/sessions/{sid}", response_class=HTMLResponse)
    def session_page(request: Request, sid: str, _s=Depends(admin)):
        key, s = live_session(sid)
        names = {t.id: t.name for t in vault.list_tokens()}
        return page(request, "session_live.html", sid=sid, key=key, s=s, agent=names.get(key[0], "?"),
                    transcript=masked(s, db.get_device(key[1]), s.transcript.text()))

    @app.get("/admin/sessions/{sid}/transcript", response_class=HTMLResponse)
    def session_transcript_partial(sid: str, _s=Depends(admin)):
        found = pool.find(sid)
        if not found:
            return HTMLResponse('<pre class="terminal">Session closed. Its transcript is in the audit log.</pre>',
                                headers={"HX-Trigger": "session-closed"})
        key, s = found
        from html import escape
        text = masked(s, db.get_device(key[1]), s.transcript.text())
        return HTMLResponse(f'<pre class="terminal" id="term">{escape(text)}</pre>')

    @app.post("/admin/sessions/{sid}/input", response_class=HTMLResponse)
    async def session_input(request: Request, sid: str, _s=Depends(admin)):
        key, s = live_session(sid)
        form = await request.form()
        hidden = "secret" in form
        line = str(form.get("secret") if hidden else form.get("line", ""))
        try:
            await run_in_threadpool(ssh.human_input, s, line, hidden)
        except (ValueError, TimeoutError) as exc:
            return HTMLResponse(f'<p class="fail">{exc}</p>')
        db.audit(actor="admin", action="ssh.session.admin_input", device_id=key[1], success=True,
                 detail="(hidden input)" if hidden else redact(line, {}))
        # Clear both inputs (out-of-band swap; no client-side script needed).
        return HTMLResponse(
            '<p class="ok">Sent.</p>'
            '<input id="line-input" name="line" placeholder="e.g. show running-config" autocomplete="off"'
            ' hx-swap-oob="true">'
            '<input id="secret-input" type="password" name="secret" autocomplete="new-password"'
            ' placeholder="password, enable secret, MFA code" hx-swap-oob="true">')

    @app.get("/admin/sessions/{sid}/terminal", response_class=HTMLResponse)
    def terminal_page(request: Request, sid: str, _s=Depends(admin)):
        key, s = live_session(sid)
        if s.mode == "exec":
            raise HTTPException(400, "This session has no terminal (exec mode)")
        names = {t.id: t.name for t in vault.list_tokens()}
        owner = "you" if key[0] == "admin" else f"agent {names.get(key[0], '?')} ({key[0]})"
        return page(request, "terminal.html", sid=sid, key=key, owner=owner)

    @app.post("/admin/devices/{device_id}/terminal")
    async def open_terminal(request: Request, device_id: str, _s=Depends(admin)):
        device = db.get_device(device_id) or _not_found()
        protocol = terminal_protocol(device, (await request.form()).get("protocol") or None)
        try:
            session = await run_in_threadpool(interactive_session, device, load_secrets(vault.key(), device),
                                              "admin", "admin", protocol)
            sid = session.sid
        except Exception as exc:  # noqa: BLE001
            return page(request, "devices.html", 502, devices=db.list_devices(), fingerprint=_fp,
                        error=f"Could not open a terminal to {device_id}: "
                              + redact_output(f"{type(exc).__name__}: {exc}", load_secrets(vault.key(), device)))
        db.audit(actor="admin", action=f"{protocol}.terminal.open", device_id=device_id, success=True, detail=sid)
        return RedirectResponse(f"/admin/sessions/{sid}/terminal", status_code=303)

    # --- terminals: the browser (watch, then take over) and the agent's CLI (cgw term) ------------
    # Whoever holds control "pumps" the SSH channel into the session transcript; every viewer
    # "tails" the transcript. So watchers never touch the channel, and everything shown is recorded.

    async def ws_status(ws: WebSocket, state: str, message: str) -> None:
        await ws.send_text(json.dumps({"type": "status", "state": state, "message": message}))

    def session_secrets(s, device: dict | None) -> dict:
        secrets = load_secrets(vault.key(), device) if device and vault.unlocked else {}
        secrets.update({f"human{i}": v for i, v in enumerate(s.human_secrets)})
        return secrets

    async def send_history(ws: WebSocket, s, device: dict | None) -> int:
        position = s.transcript.total
        history = masked(s, device, s.transcript.text())[-65536:]
        if history:
            await ws.send_bytes(history.replace("\n", "\r\n").encode())
        return position

    def _pump_once(chan, transcript, stop: threading.Event) -> bool:
        """Move what the device sent into the transcript. False once the channel is closed."""
        if chan.closed:
            return False
        deadline = time.monotonic() + 0.2
        while time.monotonic() < deadline and not stop.is_set():
            if chan.recv_ready():
                data = chan.recv(65536)
                if not data:
                    return False
                transcript.write(data)
                return True
            if chan.exit_status_ready() or chan.closed:
                return False
            time.sleep(0.01)
        return True

    class Pump:
        def __init__(self, key, s):
            self.key, self.s, self.chan, self.stop = key, s, s.conn.remote_conn, threading.Event()
            self.task = asyncio.create_task(self.run())

        async def run(self) -> str | None:
            while not self.stop.is_set():
                if not await asyncio.to_thread(_pump_once, self.chan, self.s.transcript, self.stop):
                    await asyncio.to_thread(pool.drop, self.key)
                    return "The device closed the session."
            return None

        def halt(self) -> None:
            """Synchronous, so it also works while the connection's task is being cancelled.
            The reader thread notices within 10 ms."""
            self.stop.set()
            time.sleep(0.02)

    async def tail(ws: WebSocket, s, sid: str, position: int, masker: StreamMasker,
                   stop=lambda: None) -> tuple[str, str]:
        while True:
            if (reason := stop()) is not None:
                return reason
            if pool.find(sid) is None:
                rest = masker.flush()
                if rest:
                    await ws.send_bytes(rest)
                return ("closed", "The session is closed.")
            data, position = s.transcript.read_from(position)
            out = masker.feed(data) if data else b""
            if out:
                await ws.send_bytes(out)
            await asyncio.sleep(0.05)

    def resize(chan, m: dict) -> None:
        cols, rows = int(m.get("cols", 80)), int(m.get("rows", 24))
        chan.resize_pty(width=max(20, min(cols, 400)), height=max(5, min(rows, 200)))

    async def finish(ws: WebSocket, tasks: list) -> None:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        result = next(iter(done)).result()
        if isinstance(result, tuple):  # (state, message): tell the client why, then close
            await ws_status(ws, *result)
            await ws.close()

    @app.websocket("/admin/sessions/{sid}/ws")
    async def terminal_ws(ws: WebSocket, sid: str):
        """Browser terminal. Opens watch-only: output streams live, keystrokes are ignored. `takeover`
        takes control (agents then get human_in_control) and `handback` returns to watching."""
        origin = ws.headers.get("origin") or ""
        if (urlsplit(origin).netloc != ws.headers.get("host")
                or vault.admin_session(ws.cookies.get(ADMIN_COOKIE)) is None):
            await ws.close(code=4403)  # browsers don't apply SameSite/CSRF rules to WebSockets
            return
        await ws.accept()
        found = pool.find(sid)
        if not found or found[1].mode == "exec":
            await ws_status(ws, "closed", "This session is no longer open.")
            await ws.close()
            return
        key, s = found
        device = db.get_device(key[1])
        chan = s.conn.remote_conn  # the raw SSH channel underneath Netmiko
        position = await send_history(ws, s, device)
        ctl = {"pump": None, "size": None}

        async def take() -> None:
            s.takeover_requested = True  # an attached agent terminal lets go
            try:
                got = await acquire_lock(s.lock, 15)
            finally:
                s.takeover_requested = False
            if not got:
                await ws_status(ws, "watching", "The agent is still running a command; try again in a moment.")
                return
            s.human_control = True
            db.audit(actor="admin", action="ssh.session.takeover", device_id=key[1], success=True, detail=sid)
            ctl["pump"] = Pump(key, s)
            if ctl["size"]:
                resize(chan, ctl["size"])
            await ws_status(ws, "control", "You have control. The agent's commands wait until you hand back.")

        def give_back() -> None:
            pump, ctl["pump"] = ctl["pump"], None
            if pump is None:
                return
            pump.halt()
            s.human_control = False
            s.at_custom_prompt = False
            s.last_used = time.monotonic()
            s.lock.release()
            db.audit(actor="admin", action="ssh.session.handback", device_id=key[1], success=True, detail=sid)

        async def reader():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return None
                try:
                    m = json.loads(msg.get("text") or "{}")
                except ValueError:
                    continue
                kind = m.get("type")
                if kind == "takeover" and ctl["pump"] is None:
                    await take()
                elif kind == "handback" and ctl["pump"] is not None:
                    give_back()
                    await ws_status(ws, "watching", "Handed back. Watching.")
                elif kind == "resize":
                    ctl["size"] = m
                    if ctl["pump"] is not None:
                        resize(chan, m)
                elif kind == "input" and isinstance(m.get("data"), str) and ctl["pump"] is not None:
                    await asyncio.to_thread(chan.sendall, m["data"].encode())

        try:
            await ws_status(ws, "watching", "Watching (read-only). Click Take over to type.")
            await finish(ws, [asyncio.create_task(tail(ws, s, sid, position, StreamMasker(session_secrets(s, device)))),
                              asyncio.create_task(reader())])
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            give_back()

    @app.websocket("/api/devices/{device_id}/terminal")
    async def agent_terminal(ws: WebSocket, device_id: str, history: bool = True, protocol: str | None = None):
        """The agent's own interactive terminal (used by `cgw term`): its CLI session, or a shell on
        servers (the same session as /execute with shell: true). Bearer token; credentials masked."""
        if ws.headers.get("origin"):  # not for web pages
            await ws.close(code=4403)
            return
        await ws.accept()

        async def fail(code: int, state: str, message: str) -> None:
            await ws_status(ws, state, message)
            await ws.close(code=code)

        if not vault.unlocked:
            return await fail(4503, "locked", "Gateway is locked")
        scheme, _, raw = (ws.headers.get("authorization") or "").partition(" ")
        token = vault.authenticate(raw.strip()) if scheme.lower() == "bearer" else None
        if token is None:
            return await fail(4401, "unauthorized", "Invalid or expired token")
        try:
            device = device_for(token, device_id)
            protocol = terminal_protocol(device, protocol)
        except HTTPException as exc:
            return await fail(4000 + exc.status_code, "rejected", exc.detail)
        secrets = secrets_for(device)
        human = "An administrator has taken control of this session; wait and retry."
        try:
            s = await run_in_threadpool(interactive_session, device, secrets, token.id, token.actor, protocol)
        except HumanInControl:
            return await fail(4409, "human_in_control", human)
        except Exception as exc:  # noqa: BLE001
            return await fail(4502, "connection_error", redact_output(f"{type(exc).__name__}: {exc}", secrets))
        if not await acquire_lock(s.lock, 15):
            return await fail(4409, "busy", "A command is still running in this session; retry shortly.")
        if s.human_control:
            s.lock.release()
            return await fail(4409, "human_in_control", human)
        key = (token.id, device_id, s.mode)
        s.agent_attached = True
        db.audit(actor=token.actor, action="ssh.terminal.attach", device_id=device_id, success=True, detail=s.mode)
        chan = s.conn.remote_conn
        pump = None
        try:
            position = await send_history(ws, s, device) if history else s.transcript.total
            pump = Pump(key, s)
            await ws_status(ws, "control", "connected")

            async def reader():
                line = ""
                while True:
                    msg = await ws.receive()
                    if msg["type"] == "websocket.disconnect":
                        return None
                    try:
                        m = json.loads(msg.get("text") or "{}")
                    except ValueError:
                        continue
                    if m.get("type") == "resize":
                        resize(chan, m)
                    elif m.get("type") == "input" and isinstance(m.get("data"), str):
                        await asyncio.to_thread(chan.sendall, m["data"].encode())
                        for ch in m["data"]:  # audit what the agent typed, line by line
                            if ch in "\r\n":
                                if line.strip():
                                    db.audit(actor=token.actor, action="ssh.terminal.input", device_id=device_id,
                                             success=True, detail=redact(line, secrets)[:500])
                                line = ""
                            elif ch in "\x7f\b":
                                line = line[:-1]
                            elif ch.isprintable():
                                line += ch

            version, checked = device.get("updated_at"), time.monotonic()

            def preempted():
                nonlocal checked
                if s.takeover_requested:
                    return ("human_in_control", human)
                if time.monotonic() - checked >= 2:  # the token or the device may have changed since attaching
                    checked = time.monotonic()
                    now = vault.authenticate(raw.strip()) if vault.unlocked else None
                    current = db.get_device(device_id)
                    if now is None:
                        return ("unauthorized", "The token has expired or was revoked.")
                    if (not current or not current["enabled"] or not now.allows(device_id)
                            or current.get("updated_at") != version):
                        return ("rejected", "The device was changed, disabled or removed; reconnect.")
                return None

            async def watch_pump():
                reason = await pump.task
                if reason:
                    await asyncio.sleep(0.2)  # let the tail deliver the last output
                    return ("closed", reason)
                await asyncio.Event().wait()

            masker = StreamMasker(session_secrets(s, device))
            await finish(ws, [asyncio.create_task(tail(ws, s, s.sid, position, masker, preempted)),
                              asyncio.create_task(reader()),
                              asyncio.create_task(watch_pump())])
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            if pump is not None:
                pump.halt()
            s.agent_attached = False
            s.at_custom_prompt = False
            s.last_used = time.monotonic()
            s.lock.release()
            db.audit(actor=token.actor, action="ssh.terminal.detach", device_id=device_id, success=True,
                     detail=s.mode)

    @app.post("/admin/sessions/{sid}/close")
    def session_close(sid: str, _s=Depends(admin)):
        key, _ = live_session(sid)
        pool.drop(key)
        return RedirectResponse("/admin/sessions", status_code=303)

    @app.get("/admin/transcripts/{transcript_id}", response_class=HTMLResponse)
    def transcript_page(request: Request, transcript_id: int, _s=Depends(admin)):
        t = db.get_transcript(transcript_id)
        if not t:
            raise HTTPException(404, "Transcript not found")
        raw = request.query_params.get("raw") == "1"
        return page(request, "transcript.html", t={**t, "transcript": t["transcript"] if raw else tidy(t["transcript"])},
                    raw=raw)

    # --- audit --------------------------------------------------------------------------------
    @app.get("/admin/audit", response_class=HTMLResponse)
    def audit_page(request: Request, page_no: int = 1, _s=Depends(admin)):
        page_no = max(page_no, 1)
        entries = db.list_audit(limit=101, offset=(page_no - 1) * 100)
        return page(request, "audit.html", entries=entries[:100], page_no=page_no, has_next=len(entries) > 100)

    return app


def _fp(host_key: str | None) -> str | None:
    return host_key_fingerprint(host_key) if host_key else None


def _not_found():
    raise HTTPException(404, "Device not found")
